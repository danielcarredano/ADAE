from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.trust import (
    SupabaseAccessTokenVerifier,
    TrustAnchorError,
    TrustAnchorJwsError,
    TrustAnchorProofError,
    create_revocation_jws,
    jwk_thumbprint,
    trust_anchor_subject_digest,
    verify_ed25519_proof,
    verify_revocation_jws,
)


def make_key(kid: str):
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    import base64
    public = {
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": kid,
        "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
    }
    return private, public


def test_rfc7638_thumbprint_and_ed25519_proof():
    private, public = make_key("issuer-key-1")
    message = b"ada-key-possession-v1\nchallenge"
    signature = private.sign(message)
    import base64
    encoded = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")

    first = jwk_thumbprint(public)
    assert jwk_thumbprint({**public, "alg": "EdDSA", "kid": "different-display-id"}) == first
    assert len(first) == 43
    verify_ed25519_proof(public, message, encoded)
    with pytest.raises(TrustAnchorProofError, match="did not verify"):
        verify_ed25519_proof(public, message + b"tampered", encoded)


def test_private_jwk_material_is_rejected():
    _, public = make_key("issuer-key-2")
    with pytest.raises(TrustAnchorProofError, match="private JWK"):
        jwk_thumbprint({**public, "d": "must-never-be-stored"})


def test_revocation_jws_binds_authority_tenant_target_reason_and_time():
    authority_private, authority_jwk = make_key("revocation-authority-1")
    _, target_jwk = make_key("issuer-key-3")
    now = datetime.now(UTC).replace(microsecond=0)
    effective_at = now - timedelta(seconds=1)
    subject_digest = trust_anchor_subject_digest(target_jwk)
    compact = create_revocation_jws(
        signer=authority_private, authority_key_id=authority_jwk["kid"],
        authority_subject="urn:example:revocation-authority", tenant_id="tenant-1",
        subject_digest=subject_digest, reason_code="key_compromise",
        effective_at=effective_at, now=now,
    )
    claims = verify_revocation_jws(
        compact, authority_public_jwk=authority_jwk,
        authority_key_id=authority_jwk["kid"],
        authority_subject="urn:example:revocation-authority", tenant_id="tenant-1",
        subject_digest=subject_digest, reason_code="key_compromise",
        effective_at=effective_at, now=now,
    )
    assert claims["subject_digest"] == subject_digest
    with pytest.raises(TrustAnchorJwsError, match="tenant_id"):
        verify_revocation_jws(
            compact, authority_public_jwk=authority_jwk,
            authority_key_id=authority_jwk["kid"],
            authority_subject="urn:example:revocation-authority", tenant_id="other-tenant",
            subject_digest=subject_digest, reason_code="key_compromise",
            effective_at=effective_at, now=now,
        )


def test_revocation_jws_rejects_wrong_authority_and_expiry():
    authority_private, authority_jwk = make_key("revocation-authority-2")
    other_private, _ = make_key("other-authority")
    _, target_jwk = make_key("issuer-key-4")
    now = datetime.now(UTC).replace(microsecond=0)
    effective_at = now - timedelta(seconds=1)
    subject_digest = trust_anchor_subject_digest(target_jwk)
    wrong = create_revocation_jws(
        signer=other_private, authority_key_id=authority_jwk["kid"],
        authority_subject="urn:example:revocation-authority", tenant_id="tenant-1",
        subject_digest=subject_digest, reason_code="key_compromise",
        effective_at=effective_at, now=now,
    )
    kwargs = {
        "authority_public_jwk": authority_jwk, "authority_key_id": authority_jwk["kid"],
        "authority_subject": "urn:example:revocation-authority", "tenant_id": "tenant-1",
        "subject_digest": subject_digest, "reason_code": "key_compromise",
        "effective_at": effective_at, "now": now,
    }
    with pytest.raises(TrustAnchorJwsError, match="signature did not verify"):
        verify_revocation_jws(wrong, **kwargs)
    expired = create_revocation_jws(
        signer=authority_private, authority_key_id=authority_jwk["kid"],
        authority_subject="urn:example:revocation-authority", tenant_id="tenant-1",
        subject_digest=subject_digest, reason_code="key_compromise",
        effective_at=now - timedelta(minutes=10, seconds=1), now=now - timedelta(minutes=10), ttl_seconds=30,
    )
    with pytest.raises(TrustAnchorJwsError, match="expired"):
        verify_revocation_jws(expired, **kwargs)


class StaticKeyResolver:
    def __init__(self, key):
        self.key = key

    def get_signing_key_from_jwt(self, token):
        return SimpleNamespace(key=self.key)


def test_supabase_token_verifier_derives_actor_from_verified_jwt():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key()
    issuer = "https://example.supabase.co/auth/v1"
    verifier = SupabaseAccessTokenVerifier(
        issuer=issuer, jwks_url=issuer + "/.well-known/jwks.json",
        key_resolver=StaticKeyResolver(public),
    )
    now = datetime.now(UTC)
    subject = str(uuid.uuid4())
    claims = {
        "iss": issuer, "aud": "authenticated", "sub": subject,
        "role": "authenticated", "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    token = jwt.encode(claims, private, algorithm="RS256", headers={"kid": "test-key"})
    assert verifier.subject(token) == subject


def test_supabase_token_verifier_rejects_wrong_role_and_forgery():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = "https://example.supabase.co/auth/v1"
    verifier = SupabaseAccessTokenVerifier(
        issuer=issuer, jwks_url=issuer + "/.well-known/jwks.json",
        key_resolver=StaticKeyResolver(private.public_key()),
    )
    now = datetime.now(UTC)
    claims = {
        "iss": issuer, "aud": "authenticated", "sub": str(uuid.uuid4()),
        "role": "service_role", "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    token = jwt.encode(claims, private, algorithm="RS256")
    with pytest.raises(TrustAnchorError, match="role"):
        verifier.subject(token)
    with pytest.raises(TrustAnchorError, match="invalid"):
        verifier.subject(token + "tampered")


def test_revocation_jws_supports_delegation_subject_type():
    authority_private, authority_jwk = make_key("revocation-authority-delegation")
    now = datetime.now(UTC).replace(microsecond=0)
    effective_at = now - timedelta(seconds=1)
    subject_digest = "sha256:" + ("a" * 64)
    compact = create_revocation_jws(
        signer=authority_private, authority_key_id=authority_jwk["kid"],
        authority_subject="urn:example:revocation-authority", tenant_id="tenant-1",
        subject_digest=subject_digest, subject_type="delegation",
        reason_code="authority_withdrawn", effective_at=effective_at, now=now,
    )
    claims = verify_revocation_jws(
        compact, authority_public_jwk=authority_jwk,
        authority_key_id=authority_jwk["kid"],
        authority_subject="urn:example:revocation-authority", tenant_id="tenant-1",
        subject_digest=subject_digest, subject_type="delegation",
        reason_code="authority_withdrawn", effective_at=effective_at, now=now,
    )
    assert claims["subject_type"] == "delegation"

