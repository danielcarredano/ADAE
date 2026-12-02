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
    if current.tzinfo is None or ttl_seconds < 30 or ttl_seconds > 600:
        raise ValueError("now must be timezone-aware and ttl_seconds must be 30..600")
    if effective_at.astimezone(UTC) > current.astimezone(UTC):
        raise ValueError("revocation effective_at cannot be in the future")
    if subject_type not in _REVOCABLE_SUBJECT_TYPES:
        raise ValueError("unsupported revocation subject_type")
    if not subject_digest.startswith("sha256:") or not _SHA256.fullmatch(subject_digest.removeprefix("sha256:")):
        raise ValueError("subject_digest must be sha256:<64 lowercase hex>")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,63}", reason_code):
        raise ValueError("invalid revocation reason code")
    issued = int(current.timestamp())
    header = {"alg": "EdDSA", "kid": authority_key_id, "typ": "ada-revocation+jws"}
    payload = {
        "ver": "ada-revocation/1", "iss": authority_subject, "aud": "ada-revocation-v1",
        "tenant_id": str(tenant_id), "subject_type": subject_type,
        "subject_digest": subject_digest, "reason_code": reason_code,
        "effective_at": int(effective_at.astimezone(UTC).timestamp()),
        "iat": issued, "exp": issued + ttl_seconds, "jti": str(uuid.uuid4()),
    }
    protected = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    body = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{protected}.{body}".encode("ascii")
    signature = signer.sign(signing_input)
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise TrustAnchorJwsError("signer did not return a 64-byte Ed25519 signature")
    return f"{protected}.{body}.{_b64url_encode(signature)}"


def verify_revocation_jws(
    compact_jws: str, *, authority_public_jwk: Mapping[str, Any], authority_key_id: str,
    authority_subject: str, tenant_id: str, subject_digest: str,
    reason_code: str, effective_at: datetime, subject_type: str = "trust_anchor_key",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify signature, issuer, audience, target, reason, expiry and effective time."""
    if not isinstance(compact_jws, str) or len(compact_jws) > 8192:
        raise TrustAnchorJwsError("revocation JWS is missing or too large")
    parts = compact_jws.split(".")
    if len(parts) != 3:
        raise TrustAnchorJwsError("revocation object must be compact JWS")
    try:
        protected_raw = _b64url_decode(parts[0])
        payload_raw = _b64url_decode(parts[1])
        signature = _b64url_decode(parts[2])
        header = _json_without_duplicate_keys(protected_raw)
        payload = _json_without_duplicate_keys(payload_raw)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TrustAnchorJwsError("revocation JWS contains invalid base64url or JSON") from exc
    if header.get("alg") != "EdDSA" or header.get("kid") != authority_key_id:
        raise TrustAnchorJwsError("revocation JWS algorithm or authority key ID mismatch")
    if header.get("typ") != "ada-revocation+jws" or "crit" in header or header.get("b64") is False:
        raise TrustAnchorJwsError("unsupported or unsafe revocation JWS header")
    if len(signature) != 64:
        raise TrustAnchorJwsError("revocation JWS signature must be exactly 64 bytes")
    key = _ed25519_public_key(authority_public_jwk)
    from cryptography.exceptions import InvalidSignature

    try:
        key.verify(signature, f"{parts[0]}.{parts[1]}".encode("ascii"))
    except InvalidSignature as exc:
        raise TrustAnchorJwsError("revocation JWS signature did not verify") from exc

    current = now or datetime.now(UTC)
    if current.tzinfo is None or effective_at.tzinfo is None:
        raise ValueError("now and effective_at must be timezone-aware")
    issued, expires, revocation_time = payload.get("iat"), payload.get("exp"), payload.get("effective_at")
    if subject_type not in _REVOCABLE_SUBJECT_TYPES:
        raise ValueError("unsupported revocation subject_type")
    required = {
        "ver": "ada-revocation/1", "iss": authority_subject, "aud": "ada-revocation-v1",
        "tenant_id": str(tenant_id), "subject_type": subject_type,
        "subject_digest": subject_digest, "reason_code": reason_code,
    }
    for name, expected in required.items():
        if payload.get(name) != expected:
            raise TrustAnchorJwsError(f"revocation JWS {name} claim mismatch")
    # The event producer has always required these formats; enforce them again
    # at the verifier boundary so malformed-but-self-consistent caller context
    # cannot turn an invalid subject or reason into a verified event.
    if not isinstance(subject_digest, str) or not subject_digest.startswith("sha256:") or not _SHA256.fullmatch(subject_digest.removeprefix("sha256:")):
        raise TrustAnchorJwsError("revocation JWS subject_digest must be sha256:<64 lowercase hex>")
    if not isinstance(reason_code, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,63}", reason_code):
        raise TrustAnchorJwsError("revocation JWS reason_code is invalid")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (issued, expires, revocation_time)):
        raise TrustAnchorJwsError("revocation JWS time claims must be integer Unix timestamps")
    now_epoch = int(current.timestamp())
    if issued > now_epoch + 30 or expires <= now_epoch or expires <= issued or expires > issued + 600:
        raise TrustAnchorJwsError("revocation JWS is expired or outside its permitted time window")
    if revocation_time != int(effective_at.astimezone(UTC).timestamp()) or revocation_time > now_epoch:
        raise TrustAnchorJwsError("revocation JWS effective_at claim mismatch or is in the future")
    if not isinstance(payload.get("jti"), str) or not payload["jti"]:
        raise TrustAnchorJwsError("revocation JWS requires a unique jti")
    return payload


class TrustAnchorLifecycle:
    """Backend adapter for transactional trust-anchor lifecycle RPCs.

    Every operation verifies a Supabase user access token and derives actor_id from
    its signed subject claim. The service-role connection remains server-only.
    """

    def __init__(self, conninfo: str, *, token_verifier: SupabaseAccessTokenVerifier, min_size: int = 1, max_size: int = 10, pool_factory=None):
        if not conninfo or not conninfo.strip():
            raise ValueError("PostgreSQL connection string is required")
        if min_size < 1 or max_size < min_size:
            raise ValueError("pool sizes must satisfy 1 <= min_size <= max_size")
        if pool_factory is None:
            try:
                from psycopg_pool import AsyncConnectionPool
            except ImportError as exc:  # pragma: no cover
                raise RuntimeError("Install psycopg[binary,pool] to use the lifecycle adapter") from exc
            pool_factory = AsyncConnectionPool
        if token_verifier is None:
            raise ValueError("a Supabase JWT verifier is required for privileged RPC access")
        self._token_verifier = token_verifier
        self._pool = pool_factory(
            conninfo, min_size=min_size, max_size=max_size,
            kwargs={"prepare_threshold": None}, open=False,
        )

    def _actor_id(self, access_token: str) -> str:
        return self._token_verifier.subject(access_token)

    async def open(self) -> None:
        await self._pool.open()
        await self._pool.wait()

    async def close(self) -> None:
        await self._pool.close()

    async def _call(self, statement: str, params: tuple[Any, ...]) -> Any:
        async with self._pool.connection() as conn, conn.transaction():
            cursor = await conn.execute(statement, params)
            row = await cursor.fetchone()
        return row[0] if row else None

    async def propose(
        self, *, tenant_id: str, access_token: str, key_id: str, key_type: str,
        subject: str, public_jwk: Mapping[str, Any], valid_until: datetime | None = None,
        rotation_from: str | None = None,
    ) -> str:
        actor_id = self._actor_id(access_token)
        jwk = dict(public_jwk)
        if jwk.get("kid") != key_id:
            raise TrustAnchorProofError("JWK kid does not match the requested key ID")
        jwk_thumbprint(jwk)
        if valid_until is not None and valid_until.tzinfo is None:
            raise ValueError("valid_until must be timezone-aware")
        value = await self._call(
            "SELECT public.ada_propose_trust_anchor(%s::uuid,%s::uuid,%s,%s,%s,%s::jsonb,%s,%s::uuid)",
            (tenant_id, actor_id, key_id, key_type, subject,
             json.dumps(jwk, separators=(",", ":"), ensure_ascii=False), valid_until, rotation_from),
        )
        return str(value)

    async def issue_challenge(self, *, tenant_id: str, access_token: str, trust_anchor_id: str) -> dict[str, Any]:
        actor_id = self._actor_id(access_token)
        value = await self._call(
            "SELECT public.ada_issue_trust_anchor_challenge(%s::uuid,%s::uuid,%s::uuid)",
            (tenant_id, actor_id, trust_anchor_id),
        )
        return json.loads(value) if isinstance(value, str) else value

    async def complete_proof(
        self, *, tenant_id: str, access_token: str, trust_anchor_id: str,
        challenge_id: str, signature_b64url: str,
    ) -> str:
        actor_id = self._actor_id(access_token)
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT c.challenge_message,c.message_digest,a.public_jwk,a.jwk_thumbprint
                   FROM public.ada_trust_anchor_challenges c
                   JOIN public.ada_trust_anchors a
                     ON a.id=c.trust_anchor_id AND a.tenant_id=c.tenant_id
                   WHERE c.tenant_id=%s::uuid AND c.trust_anchor_id=%s::uuid AND c.id=%s::uuid""",
                (tenant_id, trust_anchor_id, challenge_id),
            )
            row = await cursor.fetchone()
        if not row:
            raise TrustAnchorProofError("challenge or trust anchor not found")
        message, message_digest, public_jwk, stored_thumbprint = row
        if jwk_thumbprint(public_jwk) != stored_thumbprint:
            raise TrustAnchorProofError("stored trust-anchor JWK thumbprint mismatch")
        if hashlib.sha256(message.encode("utf-8")).hexdigest() != message_digest:
            raise TrustAnchorProofError("challenge message digest mismatch")
        verify_ed25519_proof(public_jwk, message.encode("utf-8"), signature_b64url)
        value = await self._call(
            "SELECT public.ada_record_trust_anchor_proof(%s::uuid,%s::uuid,%s::uuid,%s::uuid,%s,%s)",
            (tenant_id, actor_id, trust_anchor_id, challenge_id, message_digest, signature_b64url),
        )
        return str(value)

    async def approve(
        self, *, tenant_id: str, access_token: str, trust_anchor_id: str,
        decision: str = "approve", evidence_digest: str | None = None,
    ) -> str:
        actor_id = self._actor_id(access_token)
        digest = approval_digest(
            tenant_id=tenant_id, trust_anchor_id=trust_anchor_id,
            approver_id=actor_id, decision=decision, evidence_digest=evidence_digest,
        )
        value = await self._call(
            "SELECT public.ada_approve_trust_anchor(%s::uuid,%s::uuid,%s::uuid,%s,%s,%s)",
            (tenant_id, actor_id, trust_anchor_id, decision, digest, evidence_digest),
        )
        return str(value)

    async def activate(
        self, *, tenant_id: str, access_token: str, trust_anchor_id: str,
        overlap_seconds: int = 86400,
    ) -> dict[str, Any]:
        actor_id = self._actor_id(access_token)
        value = await self._call(
            "SELECT public.ada_activate_trust_anchor(%s::uuid,%s::uuid,%s::uuid,%s)",
            (tenant_id, actor_id, trust_anchor_id, overlap_seconds),
        )
        return json.loads(value) if isinstance(value, str) else value

    async def suspend(self, *, tenant_id: str, access_token: str, trust_anchor_id: str, reason: str) -> None:
        actor_id = self._actor_id(access_token)
        digest = hashlib.sha256(reason.encode("utf-8")).hexdigest()
        await self._call(
            "SELECT public.ada_suspend_trust_anchor(%s::uuid,%s::uuid,%s::uuid,%s)",
            (tenant_id, actor_id, trust_anchor_id, digest),
        )

    async def revoke(
        self, *, tenant_id: str, access_token: str, trust_anchor_id: str,
        authority_anchor_id: str, reason_code: str, effective_at: datetime,
        revocation_jws: str,
    ) -> str:
        actor_id = self._actor_id(access_token)
        if effective_at.tzinfo is None:
            raise ValueError("effective_at must be timezone-aware")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT target.public_jwk,target.jwk_thumbprint,
                          authority.key_id,authority.subject,authority.public_jwk,
                          authority.status,authority.key_type
                   FROM public.ada_trust_anchors target
                   JOIN public.ada_trust_anchors authority ON authority.tenant_id=target.tenant_id
                   WHERE target.tenant_id=%s::uuid AND target.id=%s::uuid
                     AND authority.id=%s::uuid""",
                (tenant_id, trust_anchor_id, authority_anchor_id),
            )
            row = await cursor.fetchone()
        if not row:
            raise TrustAnchorJwsError("target or revocation authority trust anchor not found")
        target_jwk, stored_thumb, authority_kid, authority_subject, authority_jwk, status, key_type = row
        if key_type != "revocation_authority" or status != "active":
            raise TrustAnchorJwsError("revocation authority must be active")
        if jwk_thumbprint(target_jwk) != stored_thumb:
            raise TrustAnchorJwsError("target trust-anchor JWK thumbprint mismatch")
        verify_revocation_jws(
            revocation_jws, authority_public_jwk=authority_jwk,
            authority_key_id=authority_kid, authority_subject=authority_subject,
            tenant_id=tenant_id, subject_digest=trust_anchor_subject_digest(target_jwk),
            reason_code=reason_code, effective_at=effective_at,
        )
        value = await self._call(
            "SELECT public.ada_revoke_trust_anchor(%s::uuid,%s::uuid,%s::uuid,%s::uuid,%s,%s,%s)",
            (tenant_id, actor_id, trust_anchor_id, authority_anchor_id,
             reason_code, effective_at, revocation_jws),
        )
        return str(value)

