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


def _ca(*, crl_sign: bool = True):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ADAE CRL verifier CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(9001)
        .not_valid_before(datetime.now(UTC) - timedelta(days=2))
        .not_valid_after(datetime.now(UTC) + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=crl_sign,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _leaf(ca_key, ca_cert, serial: int = 9101):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ADAE CRL leaf")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(hours=3))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return cert


def _signed_crl(
    ca_key,
    ca_cert,
    *,
    number: int | None = 1,
    revoked_serial: int | None = None,
    now: datetime | None = None,
    next_update: datetime | None = None,
    signer_key=None,
    authority_key=None,
    delta: bool = False,
    indirect: bool = False,
    include_aki: bool = True,
    revoked_reason: x509.ReasonFlags | None = None,
):
    now = now or datetime.now(UTC)
    signer_key = signer_key or ca_key
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update((now - timedelta(minutes=1)).replace(tzinfo=None))
        .next_update((next_update or now + timedelta(hours=1)).replace(tzinfo=None))
    )
    if number is not None:
        builder = builder.add_extension(x509.CRLNumber(number), critical=False)
    if include_aki:
        if authority_key is None:
            authority_key = signer_key
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(authority_key.public_key()),
            critical=False,
        )
    if delta:
        builder = builder.add_extension(x509.DeltaCRLIndicator(1), critical=True)
    if indirect:
        builder = builder.add_extension(
            x509.IssuingDistributionPoint(
                full_name=None,
                relative_name=None,
                only_contains_user_certs=False,
                only_contains_ca_certs=False,
                only_some_reasons=None,
                indirect_crl=True,
                only_contains_attribute_certs=False,
            ),
            critical=True,
        )
    if revoked_serial is not None:
        revoked_builder = (
            x509.RevokedCertificateBuilder()
            .serial_number(revoked_serial)
            .revocation_date((now - timedelta(seconds=10)).replace(tzinfo=None))
        )
        if revoked_reason is not None:
            revoked_builder = revoked_builder.add_extension(
                x509.CRLReason(revoked_reason), critical=False
            )
        builder = builder.add_revoked_certificate(revoked_builder.build())
    return builder.sign(signer_key, hashes.SHA256())


def _verify_crl(verifier, leaf, ca, crl, *, now=None, require=True):
    from ada_ledger.x509_crl import X509CrlVerifier

    assert isinstance(verifier, X509CrlVerifier)
    return verifier.verify_chain(
        (leaf,),
        trust_roots=(ca,),
        crls=(crl,),
        now=now or datetime.now(UTC),
        require_crl=require,
    )


def test_crl_verifier_accepts_signed_current_numbered_crl_and_detects_revocation():
    from ada_ledger.x509_crl import X509CrlVerifier

    ca_key, ca = _ca()
    leaf = _leaf(ca_key, ca, 9102)
    crl = _signed_crl(ca_key, ca, number=7, revoked_serial=leaf.serial_number)
    verifier = X509CrlVerifier()
    assert _verify_crl(verifier, leaf, ca, crl) is True
    assert verifier.high_water_mark(ca) == (7, crl.fingerprint(hashes.SHA256()).hex())


def test_crl_verifier_requires_a_crl_when_policy_is_mandatory():
    from ada_ledger.x509_crl import X509CrlValidationError, X509CrlVerifier

    ca_key, ca = _ca()
    leaf = _leaf(ca_key, ca)
    verifier = X509CrlVerifier()
    assert verifier.verify_chain(
        (leaf,), trust_roots=(ca,), crls=(), now=datetime.now(UTC), require_crl=False
    ) is False
    with pytest.raises(X509CrlValidationError, match="no current CRL"):
        verifier.verify_chain(
            (leaf,), trust_roots=(ca,), crls=(), now=datetime.now(UTC), require_crl=True
        )


def test_crl_verifier_rejects_missing_number_and_bad_authority_key_identifier():
    from ada_ledger.x509_crl import X509CrlValidationError, X509CrlVerifier

    ca_key, ca = _ca()
    other_key, _other_ca = _ca()
    leaf = _leaf(ca_key, ca)
    verifier = X509CrlVerifier()
    missing_number = _signed_crl(ca_key, ca, number=None)
    with pytest.raises(X509CrlValidationError, match="CRLNumber"):
        _verify_crl(verifier, leaf, ca, missing_number)
    missing_aki = _signed_crl(ca_key, ca, include_aki=False)
    with pytest.raises(X509CrlValidationError, match="mandatory AuthorityKeyIdentifier"):
        _verify_crl(verifier, leaf, ca, missing_aki)
    wrong_aki = _signed_crl(ca_key, ca, authority_key=other_key)
    with pytest.raises(X509CrlValidationError, match="authority key identifier"):
        _verify_crl(verifier, leaf, ca, wrong_aki)


def test_crl_verifier_rejects_signature_from_untrusted_signer_and_ca_without_crl_sign():
    from ada_ledger.x509_crl import X509CrlValidationError, X509CrlVerifier

    ca_key, ca = _ca()
    wrong_key, _ = _ca()
    leaf = _leaf(ca_key, ca)
    forged = _signed_crl(
        ca_key,
        ca,
        signer_key=wrong_key,
        authority_key=ca_key,
    )
    with pytest.raises(X509CrlValidationError, match="signature"):
        _verify_crl(X509CrlVerifier(), leaf, ca, forged)

    no_crl_key, no_crl_ca = _ca(crl_sign=False)
    no_crl_leaf = _leaf(no_crl_key, no_crl_ca)
    crl = _signed_crl(no_crl_key, no_crl_ca)
    with pytest.raises(X509CrlValidationError, match="cRLSign"):
        _verify_crl(X509CrlVerifier(), no_crl_leaf, no_crl_ca, crl)


@pytest.mark.parametrize(
    ("crl_kwargs", "message"),
    [
        ({"delta": True}, "delta CRLs"),
        ({"indirect": True}, "scoped, indirect"),
    ],
)
def test_crl_verifier_rejects_delta_and_indirect_crls(crl_kwargs, message):
    from ada_ledger.x509_crl import X509CrlValidationError, X509CrlVerifier

    ca_key, ca = _ca()
    leaf = _leaf(ca_key, ca)
    crl = _signed_crl(ca_key, ca, **crl_kwargs)
    with pytest.raises(X509CrlValidationError, match=message):
        _verify_crl(X509CrlVerifier(), leaf, ca, crl)


def test_crl_verifier_rejects_expired_and_not_yet_valid_crls():
    from ada_ledger.x509_crl import X509CrlValidationError, X509CrlVerifier

    ca_key, ca = _ca()
    leaf = _leaf(ca_key, ca)
    now = datetime.now(UTC)
    expired = _signed_crl(ca_key, ca, now=now - timedelta(hours=3), next_update=now - timedelta(hours=1))
    future = _signed_crl(ca_key, ca, now=now + timedelta(hours=1))
    with pytest.raises(X509CrlValidationError, match="expired"):
        _verify_crl(X509CrlVerifier(), leaf, ca, expired, now=now)
    with pytest.raises(X509CrlValidationError, match="future"):
        _verify_crl(X509CrlVerifier(), leaf, ca, future, now=now)


def test_crl_verifier_rejects_number_rollback_and_same_number_equivocation():
    from ada_ledger.x509_crl import X509CrlValidationError, X509CrlVerifier

    ca_key, ca = _ca()
    leaf = _leaf(ca_key, ca)
    verifier = X509CrlVerifier()
    crl_7 = _signed_crl(ca_key, ca, number=7)
    crl_8 = _signed_crl(ca_key, ca, number=8)
    same_number_different_content = _signed_crl(
        ca_key, ca, number=8, revoked_serial=leaf.serial_number
    )
    assert _verify_crl(verifier, leaf, ca, crl_7) is False
    assert _verify_crl(verifier, leaf, ca, crl_8) is False
    with pytest.raises(X509CrlValidationError, match="rollback"):
        _verify_crl(verifier, leaf, ca, crl_7)
    with pytest.raises(X509CrlValidationError, match="equivocation"):
        _verify_crl(verifier, leaf, ca, same_number_different_content)


def test_crl_verifier_commits_high_water_updates_only_after_full_chain_validation():
    from ada_ledger.x509_crl import X509CrlValidationError, X509CrlVerifier

    root_key, root = _ca()
    intermediate_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    intermediate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ADAE Intermediate")]))
        .issuer_name(root.subject)
        .public_key(intermediate_key.public_key())
        .serial_number(9201)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=60))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(intermediate_key.public_key()),
            critical=False,
        )
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ), critical=True,
        )
        .sign(root_key, hashes.SHA256())
    )
    leaf = _leaf(intermediate_key, intermediate, 9202)
    valid_intermediate_crl = _signed_crl(intermediate_key, intermediate, number=5)
    invalid_root_crl = _signed_crl(root_key, root, number=1, signer_key=intermediate_key, authority_key=root_key)
    verifier = X509CrlVerifier()
    with pytest.raises(X509CrlValidationError, match="signature"):
        verifier.verify_chain(
            (leaf, intermediate),
            trust_roots=(root,),
            crls=(valid_intermediate_crl, invalid_root_crl),
            now=now,
            require_crl=True,
        )
    assert verifier.high_water_mark(intermediate) is None


def test_file_crl_state_store_rejects_rollback_across_verifier_restarts(tmp_path):
    from ada_ledger.x509_crl import (
        FileX509CrlStateStore,
        X509CrlValidationError,
        X509CrlVerifier,
    )

    ca_key, ca = _ca()
    leaf = _leaf(ca_key, ca)
    path = tmp_path / "crl-state.json"
    store_a = FileX509CrlStateStore(path)
    verifier_a = X509CrlVerifier(state_store=store_a)
    crl_8 = _signed_crl(ca_key, ca, number=8)
    crl_7 = _signed_crl(ca_key, ca, number=7)

    assert _verify_crl(verifier_a, leaf, ca, crl_8) is False
    assert path.exists()
    assert path.stat().st_mode & 0o777 == 0o600
    assert store_a.lock_path.stat().st_mode & 0o777 == 0o600

    # A separately constructed verifier reloads the persisted high-water mark.
    verifier_b = X509CrlVerifier(state_store=FileX509CrlStateStore(path))
    with pytest.raises(X509CrlValidationError, match="rollback"):
        _verify_crl(verifier_b, leaf, ca, crl_7)
    assert verifier_b.high_water_mark(ca) == (
        8,
        crl_8.fingerprint(hashes.SHA256()).hex(),
    )


def test_file_crl_state_store_rejects_same_number_equivocation_after_restart(tmp_path):
    from ada_ledger.x509_crl import (
        FileX509CrlStateStore,
        X509CrlValidationError,
        X509CrlVerifier,
    )

    ca_key, ca = _ca()
    leaf = _leaf(ca_key, ca)
    path = tmp_path / "crl-state.json"
    first = _signed_crl(ca_key, ca, number=3)
    changed = _signed_crl(
        ca_key, ca, number=3, revoked_serial=leaf.serial_number
    )
    verifier_a = X509CrlVerifier(state_store=FileX509CrlStateStore(path))
    assert _verify_crl(verifier_a, leaf, ca, first) is False

    verifier_b = X509CrlVerifier(state_store=FileX509CrlStateStore(path))
    with pytest.raises(X509CrlValidationError, match="equivocation"):
        _verify_crl(verifier_b, leaf, ca, changed)


def test_file_crl_state_store_rejects_symlink_and_tampered_state(tmp_path):
    from ada_ledger.x509_crl import FileX509CrlStateStore, X509CrlValidationError

    target = tmp_path / "external.json"
    target.write_text('{"schema_version":"wrong","high_water_marks":{}}', encoding="utf-8")
    target.chmod(0o600)
    path = tmp_path / "state.json"
    path.symlink_to(target)
    with pytest.raises(X509CrlValidationError, match="unsafe"):
        FileX509CrlStateStore(path).load()
    path.unlink()

    path.write_text(
        '{"schema_version":"adae.x509-crl-state.v1","schema_version":"wrong","high_water_marks":{}}',
        encoding="utf-8",
    )
    path.chmod(0o600)
    with pytest.raises(X509CrlValidationError, match="valid JSON"):
        FileX509CrlStateStore(path).load()


def test_file_crl_state_store_rejects_group_or_world_writable_directory(tmp_path):
    from ada_ledger.x509_crl import FileX509CrlStateStore, X509CrlValidationError

    directory = tmp_path / "writable"
    directory.mkdir(mode=0o700)
    directory.chmod(0o777)
    try:
        with pytest.raises(X509CrlValidationError, match="not be group- or world-writable"):
            FileX509CrlStateStore(directory / "state.json").load()
    finally:
        directory.chmod(0o700)


def test_crl_verifier_uses_configured_persistent_state_file(tmp_path, monkeypatch):
    from ada_ledger.x509_crl import X509CrlVerifier

    ca_key, ca = _ca()
    leaf = _leaf(ca_key, ca)
    state_path = tmp_path / "configured-state.json"
    monkeypatch.setenv("ADAE_SPIFFE_X509_CRL_STATE_FILE", str(state_path))

    verifier = X509CrlVerifier.from_environment()
    crl = _signed_crl(ca_key, ca, number=12)
    assert _verify_crl(verifier, leaf, ca, crl) is False
    restarted = X509CrlVerifier.from_environment()
    assert restarted.high_water_mark(ca) == (
        12,
        crl.fingerprint(hashes.SHA256()).hex(),
    )



def test_crl_verifier_rejects_remove_from_crl_entries():
    from ada_ledger.x509_crl import X509CrlValidationError, X509CrlVerifier

    ca_key, ca = _ca()
    leaf = _leaf(ca_key, ca)
    crl = _signed_crl(
        ca_key,
        ca,
        revoked_serial=leaf.serial_number,
        revoked_reason=x509.ReasonFlags.remove_from_crl,
    )
    with pytest.raises(X509CrlValidationError, match="removeFromCRL"):
        _verify_crl(X509CrlVerifier(), leaf, ca, crl)


def _reissue_ca_with_same_key(ca_key, ca_cert, *, serial: int):
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(ca_cert.subject)
        .issuer_name(ca_cert.issuer)
        .public_key(ca_key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(days=2))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )


def test_crl_anti_rollback_survives_ca_reissuance_with_same_subject_and_key():
    from ada_ledger.x509_crl import X509CrlValidationError, X509CrlVerifier

    ca_key, original_ca = _ca()
    reissued_ca = _reissue_ca_with_same_key(ca_key, original_ca, serial=9002)
    assert original_ca.fingerprint(hashes.SHA256()) != reissued_ca.fingerprint(hashes.SHA256())

    original_leaf = _leaf(ca_key, original_ca, serial=9201)
    reissued_leaf = _leaf(ca_key, reissued_ca, serial=9202)
    verifier = X509CrlVerifier()
    original_crl = _signed_crl(ca_key, original_ca, number=10)
    assert _verify_crl(verifier, original_leaf, original_ca, original_crl) is False
    assert verifier.high_water_mark(reissued_ca) == verifier.high_water_mark(original_ca)

    rolled_back_crl = _signed_crl(ca_key, reissued_ca, number=9)
    with pytest.raises(X509CrlValidationError, match="rollback"):
        _verify_crl(verifier, reissued_leaf, reissued_ca, rolled_back_crl)


def test_crl_verifier_migrates_legacy_certificate_fingerprint_high_water(tmp_path):
    from ada_ledger.x509_crl import (
        FileX509CrlStateStore,
        X509CrlValidationError,
        X509CrlVerifier,
        _issuer_identity_digest,
    )

    ca_key, ca = _ca()
    leaf = _leaf(ca_key, ca, serial=9301)
    previous_crl = _signed_crl(ca_key, ca, number=10)
    rollback_crl = _signed_crl(ca_key, ca, number=9)
    legacy_key = ca.fingerprint(hashes.SHA256()).hex()
    store = FileX509CrlStateStore(tmp_path / "state.json")
    store.update_monotonic(
        {legacy_key: (10, previous_crl.fingerprint(hashes.SHA256()).hex())}
    )

    verifier = X509CrlVerifier(state_store=store)
    with pytest.raises(X509CrlValidationError, match="rollback"):
        _verify_crl(verifier, leaf, ca, rollback_crl)

    assert _verify_crl(verifier, leaf, ca, previous_crl) is False
    state = store.load()
    stable_key = _issuer_identity_digest(ca)
    assert state[stable_key] == state[legacy_key]
