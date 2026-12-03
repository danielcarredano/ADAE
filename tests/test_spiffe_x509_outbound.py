from __future__ import annotations

import http.server
import ssl
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ada_ledger.spiffe_x509_outbound import (
    SpiffeX509OutboundClient,
    SpiffeX509OutboundError,
)
from ada_ledger.spiffe_x509_workload_api import (
    SpiffeX509BundleSnapshot,
    SpiffeX509SvidMaterial,
)

TRUST_DOMAIN = "example.org"
CLIENT_ID = "spiffe://example.org/ns/production/sa/adae-outbound-client"
SERVER_ID = "spiffe://example.org/ns/production/sa/adae-inbound-server"
OTHER_SERVER_ID = "spiffe://example.org/ns/production/sa/not-adae-inbound-server"


def _name(value: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _root(name: str):
    key = _key()
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(name))
        .issuer_name(_name(name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(days=2)).replace(tzinfo=None))
        .not_valid_after((now + timedelta(days=30)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ), critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _leaf(root_key, root_cert, *, spiffe_id: str, server: bool, dns: str | None = None):
    key = _key()
    now = datetime.now(UTC)
    eku = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
    names = [x509.UniformResourceIdentifier(spiffe_id)]
    if dns:
        names.append(x509.DNSName(dns))
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("ADAE server" if server else "ADAE client"))
        .issuer_name(root_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(minutes=2)).replace(tzinfo=None))
        .not_valid_after((now + timedelta(hours=1)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ), critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    return key, cert


def _pem_key(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _make_crl(root_key, root_cert, revoked_cert: x509.Certificate):
    now = datetime.now(UTC)
    revoked = (
        x509.RevokedCertificateBuilder()
        .serial_number(revoked_cert.serial_number)
        .revocation_date((now - timedelta(seconds=1)).replace(tzinfo=None))
        .build()
    )
    return (
        x509.CertificateRevocationListBuilder()
        .issuer_name(root_cert.subject)
        .last_update((now - timedelta(minutes=1)).replace(tzinfo=None))
        .next_update((now + timedelta(hours=1)).replace(tzinfo=None))
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .add_revoked_certificate(revoked)
        .sign(root_key, hashes.SHA256())
    )


class _FakeWorkloadApi:
    def __init__(self, *, spiffe_id, svid, roots, crls=()):
        self.spiffe_id = spiffe_id
        self._svid = svid
        self._roots = tuple(roots)
        self._crls = tuple(crls)
        self.closed = False
        self.generation = 1

    async def start(self):
        return None

    def get_svid(self):
        return self._svid

    def get_bundle(self, trust_domain: str):
        assert trust_domain == TRUST_DOMAIN
        return SpiffeX509BundleSnapshot(
            bundles={f"spiffe://{TRUST_DOMAIN}": self._roots},
            crls=self._crls,
            generation=self.generation,
            received_at=time.monotonic(),
        )

    def replace(self, *, svid=None, roots=None, crls=None):
        if svid is not None:
            self._svid = svid
        if roots is not None:
            self._roots = tuple(roots)
        if crls is not None:
            self._crls = tuple(crls)
        self.generation += 1

    async def close(self):
        self.closed = True


def _material(spiffe_id, key, cert, roots, *, crls=(), generation=1):
    return SpiffeX509SvidMaterial(
        spiffe_id=spiffe_id,
        certificate_chain=(cert,),
        private_key=key,
        trust_bundle=tuple(roots),
        crls=tuple(crls),
        hint="",
        generation=generation,
        received_at=time.monotonic(),
    )


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    requests = 0
    peer_certificates: ClassVar[list[bytes]] = []

    def do_GET(self):
        type(self).requests += 1
        peer = self.connection.getpeercert(binary_form=True)
        if peer:
            type(self).peer_certificates.append(peer)
        body = b"ADAE-OUTBOUND-MTLS-OK"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return None


class _TlsHttpServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self, address, handler, *, cert_path: Path, key_path: Path,
        root_pem: bytes, client_trust_pem: bytes | None = None, crls=(),
    ):
        super().__init__(address, handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(str(cert_path), str(key_path))
        extra = b"".join(crl.public_bytes(serialization.Encoding.PEM) for crl in crls)
        context.load_verify_locations(cadata=((client_trust_pem or root_pem) + extra).decode("ascii"))
        if crls:
            context.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN
        self.socket = context.wrap_socket(self.socket, server_side=True)


def _write(path: Path, data: bytes):
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def _server(directory: Path, root_key, root_cert, *, server_id=SERVER_ID, crls=(), client_roots=None):
    key, cert = _leaf(root_key, root_cert, spiffe_id=server_id, server=True, dns="localhost")
    cert_path = _write(directory / f"server-{cert.serial_number}.pem", cert.public_bytes(serialization.Encoding.PEM))
    key_path = _write(directory / f"server-{cert.serial_number}-key.pem", _pem_key(key))
    server = _TlsHttpServer(
        ("127.0.0.1", 0), _RecordingHandler, cert_path=cert_path, key_path=key_path,
        root_pem=root_cert.public_bytes(serialization.Encoding.PEM),
        client_trust_pem=(
            None if client_roots is None else b"".join(
                item.public_bytes(serialization.Encoding.PEM) for item in client_roots
            )
        ),
        crls=crls,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, cert, key


def _make_client(api, *, require_crl=False):
    return SpiffeX509OutboundClient(
        api,
        peer_trust_domain=TRUST_DOMAIN,
        allowed_server_spiffe_ids=(SERVER_ID,),
        require_server_crl=require_crl,
        refresh_interval_seconds=60,
    )


@pytest.fixture(autouse=True)
def reset_recording_state():
    _RecordingHandler.requests = 0
    _RecordingHandler.peer_certificates = []


@pytest.mark.asyncio
async def test_outbound_client_uses_distinct_client_and_server_svids_and_verifies_peer_before_http(tmp_path):
    root_key, root_cert = _root("ADAE test root")
    client_key, client_cert = _leaf(root_key, root_cert, spiffe_id=CLIENT_ID, server=False)
    api = _FakeWorkloadApi(
        spiffe_id=CLIENT_ID,
        svid=_material(CLIENT_ID, client_key, client_cert, (root_cert,)),
        roots=(root_cert,),
    )
    server, thread, server_cert, _ = _server(tmp_path, root_key, root_cert)
    client = _make_client(api)
    try:
        await client.start()
        response = await client.request("GET", f"https://localhost:{server.server_port}/mcp")
        assert response.status == 200
        assert response.body == b"ADAE-OUTBOUND-MTLS-OK"
        assert response.client_spiffe_id == CLIENT_ID
        assert response.peer_spiffe_id == SERVER_ID
        assert response.peer_certificate_fingerprint == server_cert.fingerprint(hashes.SHA256()).hex()
        assert response.identity_generation == 1
        assert _RecordingHandler.requests == 1
        peer = x509.load_der_x509_certificate(_RecordingHandler.peer_certificates[0])
        assert peer.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.UniformResourceIdentifier
        ) == [CLIENT_ID]
    finally:
        await client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.asyncio
async def test_outbound_client_rejects_wrong_server_spiffe_id_before_sending_http(tmp_path):
    root_key, root_cert = _root("ADAE wrong peer root")
    client_key, client_cert = _leaf(root_key, root_cert, spiffe_id=CLIENT_ID, server=False)
    api = _FakeWorkloadApi(
        spiffe_id=CLIENT_ID,
        svid=_material(CLIENT_ID, client_key, client_cert, (root_cert,)),
        roots=(root_cert,),
    )
    server, thread, _, _ = _server(tmp_path, root_key, root_cert, server_id=OTHER_SERVER_ID)
    client = _make_client(api)
    try:
        await client.start()
        with pytest.raises(SpiffeX509OutboundError, match="peer SPIFFE ID"):
            await client.request("GET", f"https://localhost:{server.server_port}/must-not-send")
        assert _RecordingHandler.requests == 0
    finally:
        await client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.asyncio
async def test_outbound_client_fails_closed_without_required_crl(tmp_path):
    root_key, root_cert = _root("ADAE CRL required root")
    client_key, client_cert = _leaf(root_key, root_cert, spiffe_id=CLIENT_ID, server=False)
    api = _FakeWorkloadApi(
        spiffe_id=CLIENT_ID,
        svid=_material(CLIENT_ID, client_key, client_cert, (root_cert,)),
        roots=(root_cert,),
    )
    server, thread, _, _ = _server(tmp_path, root_key, root_cert)
    client = _make_client(api, require_crl=True)
    try:
        with pytest.raises(SpiffeX509OutboundError, match="no CRL"):
            await client.start()
        assert _RecordingHandler.requests == 0
    finally:
        await client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.asyncio
async def test_outbound_client_rejects_server_revoked_by_signed_crl(tmp_path):
    root_key, root_cert = _root("ADAE CRL revoked root")
    client_key, client_cert = _leaf(root_key, root_cert, spiffe_id=CLIENT_ID, server=False)
    server_key, server_cert = _leaf(root_key, root_cert, spiffe_id=SERVER_ID, server=True, dns="localhost")
    crl = _make_crl(root_key, root_cert, server_cert)
    api = _FakeWorkloadApi(
        spiffe_id=CLIENT_ID,
        svid=_material(CLIENT_ID, client_key, client_cert, (root_cert,)),
        roots=(root_cert,),
        crls=(crl,),
    )
    cert_path = _write(tmp_path / "revoked-server.pem", server_cert.public_bytes(serialization.Encoding.PEM))
    key_path = _write(tmp_path / "revoked-server-key.pem", _pem_key(server_key))
    server = _TlsHttpServer(("127.0.0.1", 0), _RecordingHandler, cert_path=cert_path, key_path=key_path,
                            root_pem=root_cert.public_bytes(serialization.Encoding.PEM))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = _make_client(api, require_crl=True)
    try:
        await client.start()
        assert client.snapshot.ssl_context.cert_store_stats()["crl"] == 1
        assert client.snapshot.ssl_context.verify_flags & ssl.VERIFY_CRL_CHECK_CHAIN
        with pytest.raises(SpiffeX509OutboundError, match="request failed"):
            await client.request("GET", f"https://localhost:{server.server_port}/revoked")
        assert _RecordingHandler.requests == 0
    finally:
        await client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.asyncio
async def test_outbound_client_rotates_svid_and_trust_snapshot_without_reusing_connections(tmp_path):
    root1_key, root1_cert = _root("ADAE old root")
    client1_key, client1_cert = _leaf(root1_key, root1_cert, spiffe_id=CLIENT_ID, server=False)
    api = _FakeWorkloadApi(
        spiffe_id=CLIENT_ID,
        svid=_material(CLIENT_ID, client1_key, client1_cert, (root1_cert,)),
        roots=(root1_cert,),
    )
    server1, thread1, _, _ = _server(tmp_path, root1_key, root1_cert)
    client = _make_client(api)
    try:
        await client.start()
        first = await client.request("GET", f"https://localhost:{server1.server_port}/before")
        assert first.identity_generation == 1

        root2_key, root2_cert = _root("ADAE rotated root")
        client2_key, client2_cert = _leaf(root2_key, root2_cert, spiffe_id=CLIENT_ID, server=False)
        server2, thread2, _, _ = _server(
            tmp_path, root2_key, root2_cert, client_roots=(root1_cert, root2_cert)
        )
        api.replace(
            svid=_material(CLIENT_ID, client2_key, client2_cert, (root2_cert,), generation=2),
            roots=(root1_cert, root2_cert),
        )
        overlap_new = await client.request("GET", f"https://localhost:{server2.server_port}/overlap-new")
        assert overlap_new.status == 200
        assert overlap_new.identity_generation == 2

        # During CA overlap, the old client certificate remains accepted by the
        # server because its trust set includes both CA roots.
        api.replace(svid=_material(CLIENT_ID, client1_key, client1_cert, (root1_cert,), generation=1))
        overlap_old = await client.request("GET", f"https://localhost:{server2.server_port}/overlap-old")
        assert overlap_old.status == 200
        assert overlap_old.identity_generation == 3

        # Prune the old CA at the server and client: the new client certificate
        # works while the old client certificate is rejected during handshake.
        server3, thread3, _, _ = _server(
            tmp_path, root2_key, root2_cert, client_roots=(root2_cert,)
        )
        api.replace(
            svid=_material(CLIENT_ID, client2_key, client2_cert, (root2_cert,), generation=2),
            roots=(root2_cert,),
        )
        pruned = await client.request("GET", f"https://localhost:{server3.server_port}/pruned-new")
        assert pruned.status == 200
        assert pruned.identity_generation == 4
        assert pruned.peer_spiffe_id == SERVER_ID

        api.replace(svid=_material(CLIENT_ID, client1_key, client1_cert, (root1_cert,), generation=1))
        with pytest.raises(SpiffeX509OutboundError, match="request failed"):
            await client.request("GET", f"https://localhost:{server3.server_port}/must-reject-old-ca")
        assert _RecordingHandler.requests == 4

        await client.close()
        for live_server, live_thread in ((server2, thread2), (server3, thread3)):
            live_server.shutdown()
            live_server.server_close()
            live_thread.join(timeout=2)
    finally:
        if not client._closed:
            await client.close()
        server1.shutdown()
        server1.server_close()
        thread1.join(timeout=2)
