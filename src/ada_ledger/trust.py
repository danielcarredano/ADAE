from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any


class TrustAnchorError(RuntimeError):
    """Base class for trust-anchor lifecycle failures."""


class TrustAnchorProofError(TrustAnchorError):
    """A proof-of-possession signature failed validation."""


class TrustAnchorJwsError(TrustAnchorError):
    """A signed revocation object failed validation."""


_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_REVOCABLE_SUBJECT_TYPES = frozenset({
    "passport", "delegation", "agent_key", "issuer_key", "executor_key",
    "organization_key", "principal_approval_key", "authority_source_key",
    "workload_identity_issuer_key", "trust_anchor_key",
})
class SupabaseAccessTokenVerifier:
    """Validate Supabase user access tokens before privileged service-role RPCs."""
    def __init__(self, *, issuer: str, jwks_url: str, audience: str = "authenticated",
                 algorithms: tuple[str, ...] = ("ES256", "RS256"), key_resolver: Any | None = None):
        if not issuer or not jwks_url or not audience:
            raise ValueError("issuer, JWKS URL and audience are required")
        if not algorithms or any(a not in {"ES256", "RS256"} for a in algorithms):
            raise ValueError("only explicitly configured asymmetric JWT algorithms are supported")
        if key_resolver is None:
            try:
                from jwt import PyJWKClient
            except ImportError as exc:
                raise RuntimeError("Install PyJWT[crypto] to verify Supabase access tokens") from exc
            key_resolver = PyJWKClient(jwks_url, cache_jwk_set=True, lifespan=300)
        self.issuer, self.audience, self.algorithms, self.key_resolver = issuer, audience, algorithms, key_resolver

    def subject(self, access_token: str) -> str:
        if not isinstance(access_token, str) or not access_token or len(access_token) > 16384:
            raise TrustAnchorError("a valid Supabase user access token is required")
        try:
            import jwt
            signing_key = self.key_resolver.get_signing_key_from_jwt(access_token)
            claims = jwt.decode(access_token, signing_key.key, algorithms=list(self.algorithms),
                                issuer=self.issuer, audience=self.audience,
                                options={"require": ["exp", "iat", "sub", "iss", "aud"]}, leeway=30)
            if claims.get("role") != "authenticated":
                raise TrustAnchorError("access token role must be authenticated")
            return str(uuid.UUID(claims["sub"]))
        except TrustAnchorError:
            raise
        except Exception as exc:
            raise TrustAnchorError("Supabase access token signature or claims are invalid") from exc




def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL.fullmatch(value):
        raise ValueError("value is not canonical base64url")
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise ValueError("invalid base64url encoding") from exc
    if _b64url_encode(raw) != value:
        raise ValueError("non-canonical base64url encoding")
    return raw


def _json_without_duplicate_keys(raw: bytes) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON member: {key}")
            result[key] = value
        return result

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    if not isinstance(value, dict):
        raise TypeError("JWS JSON segment must be an object")
    return value


def _ed25519_public_key(public_jwk: Mapping[str, Any]):
    if public_jwk.get("kty") != "OKP" or public_jwk.get("crv") != "Ed25519":
        raise TrustAnchorProofError("trust anchor is not an Ed25519 OKP JWK")
    if any(name in public_jwk for name in ("d", "p", "q", "dp", "dq", "qi", "oth")):
        raise TrustAnchorProofError("private JWK members are forbidden in trust anchors")
    try:
        raw = _b64url_decode(str(public_jwk["x"]))
    except (KeyError, ValueError) as exc:
        raise TrustAnchorProofError("trust anchor has an invalid public x coordinate") from exc
    if len(raw) != 32:
        raise TrustAnchorProofError("Ed25519 public key must be exactly 32 bytes")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        return Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise TrustAnchorProofError("public JWK is not a valid Ed25519 key") from exc


def ed25519_public_key_from_jwk(public_jwk: Mapping[str, Any]):
    """Load a public-only Ed25519 JWK as a cryptography verification key."""
    return _ed25519_public_key(public_jwk)


def jwk_thumbprint(public_jwk: Mapping[str, Any]) -> str:
    """Compute the RFC 7638 SHA-256 thumbprint for an Ed25519 public JWK."""
    _ed25519_public_key(public_jwk)
    members = {"crv": public_jwk["crv"], "kty": public_jwk["kty"], "x": public_jwk["x"]}
    canonical = json.dumps(members, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return _b64url_encode(hashlib.sha256(canonical).digest())


def verify_ed25519_proof(public_jwk: Mapping[str, Any], message: bytes, signature_b64url: str) -> None:
    """Verify a one-time trust-anchor challenge using the proposed public key."""
    if not isinstance(message, bytes) or not message:
        raise TrustAnchorProofError("proof message must be non-empty bytes")
    try:
        signature = _b64url_decode(signature_b64url)
    except ValueError as exc:
        raise TrustAnchorProofError("proof signature is not canonical base64url") from exc
    if len(signature) != 64:
        raise TrustAnchorProofError("Ed25519 signature must be exactly 64 bytes")
    key = _ed25519_public_key(public_jwk)
    from cryptography.exceptions import InvalidSignature

    try:
        key.verify(signature, message)
    except InvalidSignature as exc:
        raise TrustAnchorProofError("proof-of-possession signature did not verify") from exc


def trust_anchor_subject_digest(public_jwk: Mapping[str, Any]) -> str:
    """Digest identifier persisted in ada_revocations for a trust-anchor public key."""
    return "sha256:" + hashlib.sha256(jwk_thumbprint(public_jwk).encode("ascii")).hexdigest()


def approval_digest(
    *, tenant_id: str, trust_anchor_id: str, approver_id: str,
    decision: str, evidence_digest: str | None = None,
) -> str:
    """Hash a stable approval record; actor ID must originate from a verified Auth JWT."""
    payload = {
        "profile": "ada-trust-anchor-approval/1",
        "tenant_id": str(tenant_id),
        "trust_anchor_id": str(trust_anchor_id),
        "approver_id": str(approver_id),
        "decision": decision,
        "evidence_digest": evidence_digest,
    }
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def create_revocation_jws(
    *, signer: Any, authority_key_id: str, authority_subject: str, tenant_id: str,
    subject_digest: str, reason_code: str, effective_at: datetime,
    subject_type: str = "trust_anchor_key", now: datetime | None = None, ttl_seconds: int = 300,
) -> str:
    """Create the compact EdDSA revocation object expected by verify_revocation_jws."""
    if effective_at.tzinfo is None:
        raise ValueError("effective_at must be timezone-aware")
    current = now or datetime.now(UTC)
    if current.tzinfo is None or ttl_seconds < 30 or ttl_se