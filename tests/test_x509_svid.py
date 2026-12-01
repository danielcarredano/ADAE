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

from ada_ledger.x509_svid import SpiffeX509SvidError, SpiffeX509SvidVerifier

TRUST_DOMAIN = "example.org"
SPIFFE_ID = "spiffe://example.org/ns/production/sa/adae-gateway"


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(common_name: str):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _issue_cert(*, subject, public_key, issuer, issuer_key, is_ca: bool,
                eku: ExtendedKeyUsageOID | None = None, uri: str | None = None,
                dns: str | None = None, expired: bool = False):
    now = datetime.now(UTC)
    not_before = now - timedelta(days=3)
    not_after = now + timedelta(days=3)
    if expired:
        not_before = now - timedelta(days=4)
        not_after = now - timedelta(days=2)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before.replace(tzinfo=None))
        .not_valid_after(not_after.replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=1 if is_ca else None), critical=True)
    )
    if is_ca:
        builder = builder.add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=True,
                          crl_sign=True, encipher_only=False, decipher_only=False), critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                          data_encipherment=False, key_agreement=False, key_cert_sign=False,
                          crl_sign=False, encipher_only=False, decipher_only=False), critical=True,
        )
        if eku is not None:
            builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        names = []
        if uri is not None:
            names.append(x509.UniformResourceIdentifier(uri))
        if dns is not None:
            names.append(x509.DNSName(dns))
        if names:
            builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


class Pki:
    def __init__(self, directory: Path, *, client_id: str = SPIFFE_ID,
                 client_eku: ExtendedKeyUsageOID | None = ExtendedKeyUsageOID.CLIENT_AUTH,
                 client_uri: str | None = None, client_expired: bool = False,
                 separate_client_ca: bool = False):
        directory.mkdir(parents=True, exist_ok=True)
        self.root_key = _key()
        self.root = self._root("example.org root", self.root_key)
        self.client_root_key = _key() if separate_client_ca else self.root_key
        self.client_root = self._root("other root", self.client_root_key) if separate_client_ca else self.root
        server_key = _key()
        server_cert = _issue_cert(
            subject=_name("localhost"), public_key=server_key.public_key(), issuer=self.root,
            issuer_key=self.root_key, is_ca=False, eku=ExtendedKeyUsageOID.SERVER_AUTH, dns="localhost",
        )
        client_key = _key()
        client_cert = _issue_cert(
            subject=_name("ADAE client workload"), public_key=client_key.public_key(), issuer=self.client_root,
            issuer_key=self.client_root_key, is_ca=False, eku=client_eku,
            uri=client_id if client_uri is None else client_uri, expired=client_expired,
        )
        self.root_pem = self.root.public_bytes(serialization.Encoding.PEM)
        self.server_cert = self._write(directory / "server.pem", server_cert.public_bytes(serialization.Encoding.PEM))
        self.server_key = self._write(directory / "server-key.pem", server_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.client_cert = self._write(directory / "client.pem", client_cert.public_bytes(serialization.Encoding.PEM))
        self.client_key = self._write(directory / "client-key.pem", client_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.root_file = self._write(directory / "root.pem", self.root_pem)

    @staticmethod
    def _root(name: str, key):
        now = datetime.now(UTC)
        return (
            x509.CertificateBuilder().subject_name(_name(name)).issuer_name(_name(name))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((now - timedelta(days=10)).replace(tzinfo=None))
            .not_valid_after((now + timedelta(days=365)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                          key_encipherment=False, data_encipherment=False, key_agreement=False,
                          key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256())
        )

    @staticmethod
    def _write(path: Path, data: bytes) -> Path:
        path.write_bytes(data)
        path.chmod(0o600)
        return path


def _client_context(pki: Pki, *, include_client_cert: bool = True) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(pki.root_file))
    if include_client_cert:
        context.load_cert_chain(str(pki.client_cert), str(pki.client_key))
    return context


async def _exercise_peer(verifier: SpiffeX509SvidVerifier, pki: Pki, *,
                         forged_header: str | None = None, include_client_cert: bool = True):
    observed = asyncio.get_running_loop().create_future()
    server_context = verifier.create_server_context(
        certificate_chain_file=pki.server_cert, private_key_file=pki.server_key,
    )

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            header = await reader.readline()
            peer = writer.get_extra_info("ssl_object")
            identity = verifier.verify_ssl_object(peer)
            if not observed.done():
                observed.set_result((header.decode("ascii").strip(), identity))
        except (SpiffeX509SvidError, OSError, UnicodeError, AttributeError) as exc:  # surface peer rejection
            if not observed.done():
                observed.set_exception(exc)
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_context)
    port = server.sockets[0].getsockname()[1]
    try:
        _reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=_client_context(pki, include_client_cert=include_client_cert),
            server_hostname="localhost",
        )
        writer.write(f"X-SPIFFE-ID: {forged_header or 'spiffe://example.org/ns/forged/sa/agent'}\n".encode("ascii"))
        await writer.drain()
        result = await asyncio.wait_for(observed, timeout=3)
        writer.close()
        await writer.wait_closed()
        return result
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_live_mtls_peer_identity_comes_from_tls_certificate_not_forged_header(tmp_path: Path):
    pki = Pki(tmp_path)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    header, identity = await _exercise_peer(
        verifier, pki, forged_header="spiffe://example.org/ns/attacker/sa/forged",
    )
    assert header.endswith("spiffe://example.org/ns/attacker/sa/forged")
    assert identity.spiffe_id.value == SPIFFE_ID
    assert len(identity.sha256_fingerprint) == 64
    assert identity.not_after > identity.not_before


@pytest.mark.asyncio
async def test_live_mtls_rejects_trusted_certificate_with_wrong_spiiffe_identity(tmp_path: Path):
    pki = Pki(tmp_path, client_id="spiffe://example.org/ns/staging/sa/other")
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    with pytest.raises(SpiffeX509SvidError, match="does not match"):
        await _exercise_peer(verifier, pki)


@pytest.mark.asyncio
async def test_live_mtls_rejects_certificate_without_client_auth_eku(tmp_path: Path):
    pki = Pki(tmp_path, client_eku=ExtendedKeyUsageOID.SERVER_AUTH)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    # OpenSSL may reject this EKU during the handshake, before the Python
    # connection callback receives an SSLObject; either outcome is a hard deny.
    with pytest.raises((SpiffeX509SvidError, TimeoutError, ssl.SSLError, ConnectionError, OSError)):
        await _exercise_peer(verifier, pki)


@pytest.mark.asyncio
async def test_live_mtls_rejects_certificate_from_untrusted_bundle(tmp_path: Path):
    pki = Pki(tmp_path, separate_client_ca=True)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        await _exercise_peer(verifier, pki)


@pytest.mark.asyncio
async def test_live_mtls_rejects_expired_certificate_during_tls_handshake(tmp_path: Path):
    pki = Pki(tmp_path, client_expired=True)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        await _exercise_peer(verifier, pki)


@pytest.mark.asyncio
async def test_live_mtls_requires_client_certificate(tmp_path: Path):
    pki = Pki(tmp_path)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        await _exercise_peer(verifier, pki, include_client_cert=False)
