from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ada_ledger.x509_crl import PemFileX509CrlProvider, X509CrlFileError


def _crl():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ADAE CRL test CA")])
    now = datetime.now(UTC)
    return (
        x509.CertificateRevocationListBuilder()
        .issuer_name(name)
        .last_update((now - timedelta(minutes=1)).replace(tzinfo=None))
        .next_update((now + timedelta(hours=1)).replace(tzinfo=None))
        .add_extension(x509.CRLNumber(1), critical=False)
        .sign(key, hashes.SHA256())
    )


def _write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    path.chmod(0o644)
    return path


def test_pem_crl_provider_reads_and_deduplicates_multiple_crls(tmp_path):
    crl_a = _crl()
    crl_b = _crl()
    pem = crl_a.public_bytes(serialization.Encoding.PEM)
    pem_b = crl_b.public_bytes(serialization.Encoding.PEM)
    path = _write(tmp_path / "bundle.pem", pem + b"\n" + pem_b + b"\n" + pem)
    result = PemFileX509CrlProvider(path)()
    assert len(result) == 2
    assert {item.fingerprint(hashes.SHA256()) for item in result} == {
        crl_a.fingerprint(hashes.SHA256()), crl_b.fingerprint(hashes.SHA256())
    }


def test_pem_crl_provider_rejects_symlinks_and_writable_files(tmp_path):
    real = _write(tmp_path / "real.pem", _crl().public_bytes(serialization.Encoding.PEM))
    link = tmp_path / "link.pem"
    link.symlink_to(real)
    with pytest.raises(X509CrlFileError, match="unavailable or is a symlink"):
        PemFileX509CrlProvider(link)()
    real.chmod(0o666)
    with pytest.raises(X509CrlFileError, match="must not be group- or world-writable"):
        PemFileX509CrlProvider(real)()


def test_pem_crl_provider_rejects_untrusted_content_and_size_overflow(tmp_path):
    path = _write(tmp_path / "invalid.pem", b"not a CRL")
    with pytest.raises(X509CrlFileError, match="no CRLs"):
        PemFileX509CrlProvider(path)()
    large = _write(tmp_path / "large.pem", b"x" * 32)
    with pytest.raises(X509CrlFileError, match="invalid size"):
        PemFileX509CrlProvider(large, maximum_bytes=16)()


def test_pem_crl_provider_can_pin_file_owner(tmp_path):
    path = _write(tmp_path / "owned.pem", _crl().public_bytes(serialization.Encoding.PEM))
    with pytest.raises(X509CrlFileError, match="unexpected owner"):
        PemFileX509CrlProvider(path, required_owner_uid=os.getuid() + 1)()
