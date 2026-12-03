from __future__ import annotations

import asyncio
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ada_ledger.spiffe_x509_workload_api import (
    SpiffeX509BundleSnapshot,
    SpiffeX509SvidMaterial,
    SpiffeX509WorkloadApiError,
)
from ada_ledger.x509_svid import SpiffeX509SvidError
from ada_ledger.x509_tls_rotation import ReloadableSpiffeTlsContext

TRUST_DOMAIN = "example.org"
SERVER_ID = "spiffe://example.org/ns/production/sa/adae-gateway"
PEER_ID = "spiffe://example.org/ns/production/sa/customer-gateway"


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _build_ca(serial: int):
    now = datetime.now(UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = _name(f"ADAE rotation CA {serial}")
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=60))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _issue_leaf(ca_key, ca_cert, *, serial: int, spiffe_id: str, dns: str | None = None):
    now = datetime.now(UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    names = [x509.UniformResourceIdentifier(spiffe_id)]
    if dns:
        names.append(x509.DNSName(dns))
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(f"ADAE leaf {serial}"))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(minutes=2))
        .not_valid_after(now + timedelta(hours=3))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _crl(ca_key, ca_cert, revoked_serial: int | None, crl_number: int = 1):
    now = datetime.now(UTC)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - timedelta(seconds=10))
        .next_update(now + timedelta(hours=1))
        .add_extension(x509.CRLNumber(crl_number), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    if revoked_serial is not None:
        revoked = (
            x509.RevokedCertificateBuilder()
            .serial_number(revoked_serial)
            .revocation_date(now - timedelta(seconds=5))
            .build()
        )
        builder = builder.add_revoked_certificate(revoked)
    return builder.sign(ca_key, hashes.SHA256())


class FakeWorkloadClient:
    def __init__(self, *, ca_key, ca_cert, server_key, server_cert, server_id=SERVER_ID, crl=None):
        self.spiffe_id = server_id
        self.trust_domain = TRUST_DOMAIN
        self.ca_key = ca_key
        self.ca_cert = ca_cert
        self.ca_certs = (ca_cert,)
        self.server_issuer = ca_cert
        self.server_key = server_key
        self.server_cert = server_cert
        self.crls = (crl,) if crl is not None else ()
        self.bundle_generation = 1
        self.svid_generation = 1
        self.denied = False
        self.revoked_serials: set[int] = set()

    def set_identity(self, *, ca_key, ca_cert, server_key, server_cert, ca_certs=None, crl=None):
        self.ca_key = ca_key
        self.ca_cert = ca_cert
        self.server_issuer = ca_cert
        self.ca_certs = tuple(ca_certs or (ca_cert,))
        self.server_key = server_key
        self.server_cert = server_cert
        self.crls = (crl,) if crl is not None else ()
        self.bundle_generation += 1
        self.svid_generation += 1

    def get_bundle(self, trust_domain: str):
        if self.denied:
            raise SpiffeX509WorkloadApiError("bundle permission denied")
        assert trust_domain == TRUST_DOMAIN
        return SpiffeX509BundleSnapshot(
            bundles={f"spiffe://{trust_domain}": self.ca_certs},
            crls=self.crls,
            generation=self.bundle_generation,
            received_at=1.0,
        )

    def get_svid(self):
        if self.denied:
            raise SpiffeX509WorkloadApiError("SVID permission denied")
        return SpiffeX509SvidMaterial(
            spiffe_id=self.spiffe_id,
            certificate_chain=(self.server_cert, self.server_issuer),
            private_key=self.server_key,
            trust_bundle=self.ca_certs,
            crls=self.crls,
            hint="default",
            generation=self.svid_generation,
            received_at=1.0,
        )

    def check_revocation(self, certificate, *, issuer_chain=(), trust_domain=None, require_crl=False):
        del issuer_chain, trust_domain
        if require_crl and not self.crls:
            raise SpiffeX509WorkloadApiError("no CRL available")
        if certificate.serial_number in self.revoked_serials:
            return True
        for crl in self.crls:
            if crl.issuer != self.ca_cert.subject:
                continue
            revoked = crl.get_revoked_certificate_by_serial_number(certificate.serial_number)
            if revoked is not None:
                return True
        return False


def _peer_context(ca_cert, *, include_cert: bool = True, peer_key=None, peer_cert=None):
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.check_hostname = True
    roots = ca_cert if isinstance(ca_cert, (tuple, list)) else (ca_cert,)
    root_pem = b"".join(item.public_bytes(serialization.Encoding.PEM) for item in roots)
    context.load_verify_locations(cadata=root_pem.decode("ascii"))
    if include_cert:
        with tempfile_pair(peer_cert, peer_key) as (cert_path, key_path):
            context.load_cert_chain(cert_path, key_path)
    return context


class tempfile_pair:
    """Private temp files for the client half of the TLS fixture."""
    def __init__(self, cert, key):
        self.cert = cert
        self.key = key
        self.directory = None
        self.cert_path = None
        self.key_path = None

    def __enter__(self):
        import tempfile
        self.directory = tempfile.TemporaryDirectory(prefix="adae-test-peer-")
        Path(self.directory.name).chmod(0o700)
        self.cert_path = Path(self.directory.name) / "peer.pem"
        self.key_path = Path(self.directory.name) / "peer-key.pem"
        self.cert_path.write_bytes(self.cert.public_bytes(serialization.Encoding.PEM))
        self.key_path.write_bytes(self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        self.cert_path.chmod(0o600)
        self.key_path.chmod(0o600)
        return str(self.cert_path), str(self.key_path)

    def __exit__(self, *_):
        self.directory.cleanup()


async def _tls_request(
    port: int, context: ssl.SSLContext, *, use_sni: bool = True, server_hostname: str = "localhost"
):
    kwargs = {"ssl": context}
    if use_sni:
        kwargs["server_hostname"] = server_hostname
    else:
        kwargs["server_hostname"] = None
    reader, writer = await asyncio.open_connection("127.0.0.1", port, **kwargs)
    server_certificate = x509.load_der_x509_certificate(writer.get_extra_info("ssl_object").getpeercert(binary_form=True))
    writer.write(b"hello\n")
    await writer.drain()
    response = await asyncio.wait_for(reader.readline(), timeout=2)
    writer.close()
    await writer.wait_closed()
    return server_certificate, response


@pytest.mark.asyncio
async def test_sni_router_rotates_server_certificate_and_peer_trust_without_listener_restart():
    ca1_key, ca1 = _build_ca(1001)
    server1_key, server1 = _issue_leaf(ca1_key, ca1, serial=1101, spiffe_id=SERVER_ID, dns="localhost")
    peer1_key, peer1 = _issue_leaf(ca1_key, ca1, serial=1201, spiffe_id=PEER_ID)
    client = FakeWorkloadClient(ca_key=ca1_key, ca_cert=ca1, server_key=server1_key, server_cert=server1)
    rotation = ReloadableSpiffeTlsContext(
        trust_domain=TRUST_DOMAIN,
        server_spiffe_id=SERVER_ID,
        server_name="localhost",
        allowed_peer_spiffe_ids=(PEER_ID,),
        poll_interval_seconds=0.1,
    )
    await rotation.start(client)
    router = rotation.create_router_context()
    accepted = asyncio.Event()

    async def handle(reader, writer):
        await reader.readline()
        accepted.set()
        writer.write(b"ok\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=router)
    port = server.sockets[0].getsockname()[1]
    try:
        cert, response = await _tls_request(port, _peer_context(ca1, peer_key=peer1_key, peer_cert=peer1))
        assert cert.serial_number == 1101
        assert response == b"ok\n"
        assert rotation.snapshot.generation == 1
        with pytest.raises((ssl.SSLError, OSError, ConnectionError)):
            await _tls_request(
                port, _peer_context(ca1, peer_key=peer1_key, peer_cert=peer1),
                server_hostname="unrecognized.example.org",
            )

        ca2_key, ca2 = _build_ca(2001)
        server2_key, server2 = _issue_leaf(ca2_key, ca2, serial=2101, spiffe_id=SERVER_ID, dns="localhost")
        peer2_key, peer2 = _issue_leaf(ca2_key, ca2, serial=2201, spiffe_id=PEER_ID)

        # CA overlap phase: publish old+new roots together and begin serving a
        # new SVID. Both old and new clients continue to connect successfully.
        client.set_identity(
            ca_key=ca2_key, ca_cert=ca2, server_key=server2_key, server_cert=server2,
            ca_certs=(ca1, ca2),
        )
        assert await rotation.refresh_once() is True
        cert2, response2 = await _tls_request(port, _peer_context((ca1, ca2), peer_key=peer1_key, peer_cert=peer1))
        assert cert2.serial_number == 2101
        assert response2 == b"ok\n"
        cert2_new, response2_new = await _tls_request(port, _peer_context(ca2, peer_key=peer2_key, peer_cert=peer2))
        assert cert2_new.serial_number == 2101
        assert response2_new == b"ok\n"

        # Prune phase: after all peers move to the new CA, remove CA1 from the
        # bundle. New handshakes from old-root peers are now rejected.
        client.set_identity(
            ca_key=ca2_key, ca_cert=ca2, server_key=server2_key, server_cert=server2,
            ca_certs=(ca2,),
        )
        assert await rotation.refresh_once() is True
        assert rotation.snapshot.generation == 3
        with pytest.raises((ssl.SSLError, OSError, ConnectionError)):
            await _tls_request(port, _peer_context(ca1, peer_key=peer1_key, peer_cert=peer1))
        cert2_final, response2_final = await _tls_request(port, _peer_context(ca2, peer_key=peer2_key, peer_cert=peer2))
        assert cert2_final.serial_number == 2101
        assert response2_final == b"ok\n"
    finally:
        server.close()
        await server.wait_closed()
        await rotation.close()


@pytest.mark.asyncio
async def test_missing_sni_and_permission_denied_fail_closed_for_new_handshakes():
    ca_key, ca = _build_ca(3001)
    server_key, server_cert = _issue_leaf(ca_key, ca, serial=3101, spiffe_id=SERVER_ID, dns="localhost")
    peer_key, peer_cert = _issue_leaf(ca_key, ca, serial=3201, spiffe_id=PEER_ID)
    client = FakeWorkloadClient(ca_key=ca_key, ca_cert=ca, server_key=server_key, server_cert=server_cert)
    rotation = ReloadableSpiffeTlsContext(
        trust_domain=TRUST_DOMAIN, server_spiffe_id=SERVER_ID, server_name="localhost",
        allowed_peer_spiffe_ids=(PEER_ID,), poll_interval_seconds=0.1,
    )
    await rotation.start(client)
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=rotation.create_router_context())
    port = server.sockets[0].getsockname()[1]
    try:
        with pytest.raises((ssl.SSLError, OSError, ConnectionError)):
            await _tls_request(port, _peer_context(ca, peer_key=peer_key, peer_cert=peer_cert), use_sni=False)
        missing_peer_scope = {
            "type": "http",
            "extensions": {"tls": {"spec_version": "0.3", "client_cert_chain": []}},
        }
        with pytest.raises(SpiffeX509SvidError, match="did not present"):
            rotation.peer_verifier.verify_asgi_tls_scope(missing_peer_scope)
        client.denied = True
        with pytest.raises(SpiffeX509WorkloadApiError, match="no safe current"):
            await rotation.refresh_once()
        assert rotation.snapshot is None
        with pytest.raises((ssl.SSLError, OSError, ConnectionError)):
            await _tls_request(port, _peer_context(ca, peer_key=peer_key, peer_cert=peer_cert))
    finally:
        server.close()
        await server.wait_closed()
        await rotation.close()


@pytest.mark.asyncio
async def test_bad_replacement_rolls_back_only_while_last_server_svid_remains_trusted():
    ca_key, ca = _build_ca(4001)
    server_key, server_cert = _issue_leaf(ca_key, ca, serial=4101, spiffe_id=SERVER_ID, dns="localhost")
    client = FakeWorkloadClient(ca_key=ca_key, ca_cert=ca, server_key=server_key, server_cert=server_cert)
    rotation = ReloadableSpiffeTlsContext(
        trust_domain=TRUST_DOMAIN, server_spiffe_id=SERVER_ID, server_name="localhost",
        allowed_peer_spiffe_ids=(PEER_ID,), poll_interval_seconds=0.1,
    )
    await rotation.start(client)
    original_generation = rotation.snapshot.generation
    original_context = rotation.snapshot.ssl_context

    _bad_key, bad_cert = _issue_leaf(ca_key, ca, serial=4201, spiffe_id=SERVER_ID, dns="localhost")
    wrong_key, _ = _issue_leaf(ca_key, ca, serial=4301, spiffe_id=SERVER_ID, dns="localhost")
    client.set_identity(ca_key=ca_key, ca_cert=ca, server_key=wrong_key, server_cert=bad_cert)
    assert await rotation.refresh_once() is False
    assert rotation.snapshot.generation == original_generation + 1
    assert rotation.snapshot.server_svid.certificate_chain[0].serial_number == 4101
    assert rotation.snapshot.ssl_context is not original_context
    assert rotation.last_error == "SpiffeX509WorkloadApiError"

    # A CA rollover that removes the old root cannot roll back to the old SVID.
    ca2_key, ca2 = _build_ca(4401)
    server2_key, server2 = _issue_leaf(ca2_key, ca2, serial=4501, spiffe_id=SERVER_ID, dns="localhost")
    client.set_identity(ca_key=ca2_key, ca_cert=ca2, server_key=server2_key, server_cert=server2)
    # Inject a bad current key while the new bundle no longer trusts the old key.
    wrong2_key, _ = _issue_leaf(ca2_key, ca2, serial=4601, spiffe_id=SERVER_ID, dns="localhost")
    client.server_key = wrong2_key
    with pytest.raises(SpiffeX509WorkloadApiError, match="last-known-good identity is no longer trusted"):
        await rotation.refresh_once()
    assert rotation.snapshot is None
    await rotation.close()


def test_current_peer_verifier_rejects_revoked_svid_using_published_crl():
    ca_key, ca = _build_ca(5001)
    server_key, server_cert = _issue_leaf(ca_key, ca, serial=5101, spiffe_id=SERVER_ID, dns="localhost")
    _peer_key, peer_cert = _issue_leaf(ca_key, ca, serial=5201, spiffe_id=PEER_ID)
    crl = _crl(ca_key, ca, 5201)
    client = FakeWorkloadClient(ca_key=ca_key, ca_cert=ca, server_key=server_key, server_cert=server_cert, crl=crl)
    rotation = ReloadableSpiffeTlsContext(
        trust_domain=TRUST_DOMAIN, server_spiffe_id=SERVER_ID, server_name="localhost",
        allowed_peer_spiffe_ids=(PEER_ID,), require_peer_crl=True,
    )
    # Publish directly; no watcher is needed for this verifier-only check.
    rotation._client = client
    rotation._closed = False
    assert asyncio.run(rotation.refresh_once()) is True
    scope = {
        "type": "http",
        "extensions": {"tls": {"spec_version": "0.3", "client_cert_chain": [
            peer_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            ca.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        ]}},
    }
    with pytest.raises(SpiffeX509SvidError, match="revoked"):
        rotation.peer_verifier.verify_asgi_tls_scope(scope)
    rotation._closed = True


@pytest.mark.asyncio
async def test_managed_host_starts_rotation_before_tls_listener_and_shuts_it_down_cleanly():
    from ada_ledger.host import ManagedRuntimeASGI

    ca_key, ca = _build_ca(6001)
    server_key, server_cert = _issue_leaf(ca_key, ca, serial=6101, spiffe_id=SERVER_ID, dns="localhost")
    peer_key, peer_cert = _issue_leaf(ca_key, ca, serial=6201, spiffe_id=PEER_ID)
    del peer_key, peer_cert
    client = FakeWorkloadClient(ca_key=ca_key, ca_cert=ca, server_key=server_key, server_cert=server_cert)

    class Ledger:
        async def health_check(self):
            return True

    class Runtime:
        def __init__(self):
            self.ledger = Ledger()
            self.x509_workload_api_client = client
            self.closed = False

        async def app(self, scope, receive, send):
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return

        async def close(self):
            self.closed = True

    runtime = Runtime()
    app = ManagedRuntimeASGI(
        lambda: runtime,
        x509_server_spiffe_id=SERVER_ID,
        x509_server_name="localhost",
        x509_trust_domain=TRUST_DOMAIN,
        x509_allowed_peer_spiffe_ids=(PEER_ID,),
    )
    receive = asyncio.Queue()
    sent = asyncio.Queue()
    task = asyncio.create_task(app({"type": "lifespan"}, receive.get, sent.put))
    try:
        await receive.put({"type": "lifespan.startup"})
        startup = await asyncio.wait_for(sent.get(), timeout=2)
        assert startup["type"] == "lifespan.startup.complete"
        assert app._tls_rotation is not None
        assert app._tls_rotation.snapshot is not None
        assert app._transport_peer_verifier is app._tls_rotation.peer_verifier

        from anycorn.config import Config

        from ada_ledger.x509_tls_rotation import SpiffeTlsRouterConfigMixin

        class AnycornConfig(SpiffeTlsRouterConfigMixin, Config):
            pass

        router_config = AnycornConfig(app)
        assert router_config.ssl_enabled is True
        router = router_config.create_ssl_context()
        assert isinstance(router, ssl.SSLContext)
        await receive.put({"type": "lifespan.shutdown"})
        shutdown = await asyncio.wait_for(sent.get(), timeout=2)
        assert shutdown["type"] == "lifespan.shutdown.complete"
        await asyncio.wait_for(task, timeout=2)
        assert runtime.closed is True
        assert app._tls_rotation is None
    finally:
        if not task.done():
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task


@pytest.mark.asyncio
async def test_server_svid_revocation_or_required_missing_crl_clears_tls_snapshot():
    ca_key, ca = _build_ca(7001)
    server_key, server_cert = _issue_leaf(ca_key, ca, serial=7101, spiffe_id=SERVER_ID, dns="localhost")
    client = FakeWorkloadClient(ca_key=ca_key, ca_cert=ca, server_key=server_key, server_cert=server_cert)
    rotation = ReloadableSpiffeTlsContext(
        trust_domain=TRUST_DOMAIN, server_spiffe_id=SERVER_ID, server_name="localhost",
        allowed_peer_spiffe_ids=(PEER_ID,), require_server_crl=True,
    )
    rotation._client = client
    rotation._closed = False
    with pytest.raises(SpiffeX509WorkloadApiError, match="could not be loaded"):
        await rotation.refresh_once()
    assert rotation.snapshot is None

    crl = _crl(ca_key, ca, None)
    client.crls = (crl,)
    assert await rotation.refresh_once() is True
    assert rotation.snapshot is not None
    client.crls = (_crl(ca_key, ca, 7101, crl_number=2),)
    with pytest.raises(SpiffeX509WorkloadApiError, match="last-known-good identity is no longer trusted"):
        await rotation.refresh_once()
    assert rotation.snapshot is None
    rotation._closed = True


@pytest.mark.asyncio
async def test_inbound_tls_handshake_rejects_revoked_peer_from_signed_crl():
    ca_key, ca = _build_ca(8101)
    server_key, server_cert = _issue_leaf(
        ca_key, ca, serial=8102, spiffe_id=SERVER_ID, dns="localhost"
    )
    peer_key, peer_cert = _issue_leaf(ca_key, ca, serial=8103, spiffe_id=PEER_ID)
    revoked_crl = _crl(ca_key, ca, peer_cert.serial_number, crl_number=1)
    client = FakeWorkloadClient(
        ca_key=ca_key,
        ca_cert=ca,
        server_key=server_key,
        server_cert=server_cert,
        crl=revoked_crl,
    )
    rotation = ReloadableSpiffeTlsContext(
        trust_domain=TRUST_DOMAIN,
        server_spiffe_id=SERVER_ID,
        server_name="localhost",
        allowed_peer_spiffe_ids=(PEER_ID,),
        require_peer_crl=True,
    )
    await rotation.start(client)
    accepted = asyncio.Event()

    async def handle(reader, writer):
        accepted.set()
        try:
            request = await reader.read(4096)
            if request:
                writer.write(b"ok\n")
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(
        handle, "127.0.0.1", 0, ssl=rotation.create_router_context()
    )
    port = server.sockets[0].getsockname()[1]
    try:
        assert rotation.snapshot.ssl_context.verify_flags & ssl.VERIFY_CRL_CHECK_CHAIN
        peer_context = _peer_context(ca, peer_key=peer_key, peer_cert=peer_cert)
        rejected_response = None
        try:
            rejected_response = await _tls_request(port, peer_context)
        except (ssl.SSLError, OSError, ConnectionError):
            pass
        await asyncio.sleep(0.05)
        assert rejected_response != b"ok\n"
        assert not accepted.is_set(), "revoked client certificate reached the application listener"
        assert rotation._router_context.cert_store_stats()["crl"] == 1

        # A new certificate is accepted using the higher-numbered clean CRL.
        clean_peer_key, clean_peer_cert = _issue_leaf(
            ca_key, ca, serial=8104, spiffe_id=PEER_ID
        )
        current_crl = _crl(ca_key, ca, None, crl_number=2)
        client.set_identity(
            ca_key=ca_key,
            ca_cert=ca,
            server_key=server_key,
            server_cert=server_cert,
            crl=current_crl,
        )
        assert await rotation.refresh_once() is True
        assert rotation.snapshot.ssl_context.verify_flags & ssl.VERIFY_CRL_CHECK_CHAIN
        assert rotation.snapshot.ssl_context.cert_store_stats()["crl"] == 1
        clean_peer_context = _peer_context(
            ca, peer_key=clean_peer_key, peer_cert=clean_peer_cert
        )
        cert, response = await _tls_request(port, clean_peer_context)
        assert cert.serial_number == server_cert.serial_number
        assert response == b"ok\n"
        assert accepted.is_set()
        assert rotation._router_context.cert_store_stats()["crl"] == 2
    finally:
        server.close()
        await server.wait_closed()
        await rotation.close()



@pytest.mark.asyncio
async def test_inbound_tls_can_require_crl_from_protected_file_when_workload_api_has_none(tmp_path):
    from ada_ledger.x509_crl import PemFileX509CrlProvider

    ca_key, ca = _build_ca(8201)
    server_key, server_cert = _issue_leaf(
        ca_key, ca, serial=8202, spiffe_id=SERVER_ID, dns="localhost"
    )
    peer_key, peer_cert = _issue_leaf(ca_key, ca, serial=8203, spiffe_id=PEER_ID)
    crl = _crl(ca_key, ca, peer_cert.serial_number, crl_number=1)
    client = FakeWorkloadClient(
        ca_key=ca_key,
        ca_cert=ca,
        server_key=server_key,
        server_cert=server_cert,
        crl=None,
    )
    crl_file = tmp_path / "trusted-crls.pem"
    crl_file.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    crl_file.chmod(0o600)

    rotation = ReloadableSpiffeTlsContext(
        trust_domain=TRUST_DOMAIN,
        server_spiffe_id=SERVER_ID,
        server_name="localhost",
        allowed_peer_spiffe_ids=(PEER_ID,),
        require_server_crl=True,
        require_peer_crl=True,
        additional_crl_provider=PemFileX509CrlProvider(crl_file),
    )
    await rotation.start(client)
    reached_application = asyncio.Event()

    async def handle(reader, writer):
        reached_application.set()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(
        handle, "127.0.0.1", 0, ssl=rotation.create_router_context()
    )
    port = server.sockets[0].getsockname()[1]
    try:
        assert rotation.snapshot.ssl_context.cert_store_stats()["crl"] == 1
        assert rotation._router_context.cert_store_stats()["crl"] == 1
        context = _peer_context(ca, peer_key=peer_key, peer_cert=peer_cert)
        try:
            await _tls_request(port, context)
        except (ssl.SSLError, OSError, ConnectionError):
            pass
        await asyncio.sleep(0.05)
        assert not reached_application.is_set()
    finally:
        server.close()
        await server.wait_closed()
        await rotation.close()
