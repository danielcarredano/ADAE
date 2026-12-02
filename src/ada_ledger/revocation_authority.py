"""Scoped revocation authority (M6).

A revocation is a signed request (compact JWS, EdDSA) naming one typed
subject. Who may sign it is restricted:

* ``tenant`` authority — a key registered as an active ``revocation_authority``
  trust anchor for the tenant — may revoke any subject in that tenant
  (delegations, principals, keys, workloads/executors, certificates);
* ``delegation`` authority — a principal that appears as the *issuer* of hop
  ``h`` of a verified delegation chain, proving possession of the key that
  signs hop ``h`` — may revoke only its own subtree: the delegations at hops
  ``>= h``, the delegatee principals of hops ``>= h`` and their delegated
  signing keys. It cannot revoke its ancestors, siblings outside the chain,
  workloads, executors, or anything in another tenant.

The verified request is what the ledger appends as the revocation event; the
authority decision (kind, revoker, key thumbprint, scope chain digest) is
recorded next to it.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .canonical_json import canonicalize_json, sha256_json
from .delegation import DelegationChainError, delegation_digest, verify_delegation_chain
from .revocation_subjects import (
    SUBJECT_TYPES,
    key_subject_digest,
    principal_subject_digest,
)
from .trust import ed25519_public_key_from_jwk, jwk_thumbprint

REQUEST_TYP = "adae-revocation-request+jws"
REQUEST_PROFILE = "adae-revocation-request/1"
_TENANT_ONLY_TYPES = {"workload", "executor", "executor_key", "certificate", "organization_key",
                      "workload_identity_issuer_key", "trust_anchor_key", "issuer"}


class RevocationScopeError(PermissionError):
    """The signer is not authorized to revoke the requested subject."""


@dataclass(frozen=True, slots=True)
class VerifiedRevocationRequest:
    compact_jws: str
    event_digest: str
    tenant_id: str
    jti: str
    revoker: str
    authority: str
    revoker_key_id: str
    revoker_key_thumbprint: str
    subject_type: str
    subject_digest: str
    reason_code: str
    effective_at: int
    scope_chain_digest: str | None
    scope_hop: int | None


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if _b64(raw) != value:
        raise RevocationScopeError("non-canonical base64url")
    return raw


def scope_chain_digest(chain: Sequence[Mapping[str, Any]]) -> str:
    return sha256_json([delegation_digest(item) for item in chain])


def create_revocation_request(
    *, signer: Any, tenant_id: str, revoker: str, authority: str, subject_type: str, subject_digest: str,
    reason_code: str, scope_chain: Sequence[Mapping[str, Any]] | None = None,
    effective_at: datetime | None = None, now: datetime | None = None, ttl_seconds: int = 300,
    jti: str | None = None,
) -> str:
    current = now or datetime.now(UTC)
    if current.tzinfo is None or not tenant_id or not revoker:
        raise ValueError("now must be timezone-aware and tenant_id/revoker must be non-empty")
    if authority not in {"tenant", "delegation"}:
        raise ValueError("authority must be tenant or delegation")
    if ttl_seconds < 30 or ttl_seconds > 600:
        raise ValueError("ttl_seconds must be 30..600")
    if jti is not None and (not isinstance(jti, str) or not jti or len(jti) > 128):
        raise ValueError("jti must be a non-empty string of at most 128 characters")
    if authority == "delegation" and not scope_chain:
        raise ValueError("delegation authority requires a scope chain")
    if authority == "tenant" and scope_chain:
        raise ValueError("tenant authority requests carry no scope chain")
    header = {"alg": "EdDSA", "kid": signer.kid, "typ": REQUEST_TYP}
    payload = {
        "profile": REQUEST_PROFILE, "tenant_id": tenant_id, "jti": jti or str(uuid.uuid4()), "iss": revoker,
        "authority": authority, "subject_type": subject_type, "subject_digest": subject_digest,
        "reason_code": reason_code, "effective_at": int((effective_at or current).timestamp()),
        "scope_chain_digest": scope_chain_digest(scope_chain) if scope_chain else None,
        "iat": int(current.timestamp()), "exp": int(current.timestamp()) + ttl_seconds,
    }
    signing_input = f"{_b64(canonicalize_json(header))}.{_b64(canonicalize_json(payload))}"
    return f"{signing_input}.{_b64(signer.sign(signing_input.encode('ascii')))}"


def _decode(compact: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    if not isinstance(compact, str) or len(compact) > 16384 or compact.count(".") != 2:
        raise RevocationScopeError("revocation request must be a compact JWS")
    h, p, s = compact.split(".")
    try:
        header = json.loads(_unb64(h))
        payload = json.loads(_unb64(p))
        signature = _unb64(s)
    except (ValueError, json.JSONDecodeError) as exc:
        raise RevocationScopeError("revocation request is not valid JWS") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise RevocationScopeError("revocation request header/payload must be objects")
    if canonicalize_json(header) != _unb64(h) or canonicalize_json(payload) != _unb64(p):
        raise RevocationScopeError("revocation request must be JCS-encoded")
    if set(header) != {"alg", "kid", "typ"} or header["alg"] != "EdDSA" or header["typ"] != REQUEST_TYP:
        raise RevocationScopeError("revocation request header must be exactly alg=EdDSA, kid, typ")
    if not isinstance(header["kid"], str) or not header["kid"]:
        raise RevocationScopeError("revocation request key ID must be a non-empty string")
    if len(signature) != 64:
        raise RevocationScopeError("Ed25519 signature must be 64 bytes")
    return header, payload, signature, f"{h}.{p}".encode("ascii")


def verify_revocation_request(
    compact_jws: str,
    *,
    tenant_id: str,
    tenant_authority_keys: Mapping[str, Mapping[str, Any]] | None = None,
    tenant_authority_subjects: Mapping[str, str] | None = None,
    scope_chain: Sequence[Mapping[str, Any]] | None = None,
    trusted_root_keys: Mapping[str, Mapping[str, Any]] | None = None,
    now: datetime | None = None,
) -> VerifiedRevocationRequest:
    """Verify signature, freshness and *scope* of a revocation request."""
    header, payload, signature, signing_input = _decode(compact_jws)
    expected = {"profile", "tenant_id", "jti", "iss", "authority", "subject_type", "subject_digest",
                "reason_code", "effective_at", "scope_chain_digest", "iat", "exp"}
    if set(payload) != expected or payload["profile"] != REQUEST_PROFILE:
        raise RevocationScopeError("revocation request payload has missing or unknown fields")
    if payload["tenant_id"] != tenant_id:
        raise RevocationScopeError("revocation request belongs to another tenant")
    current = int((now or datetime.now(UTC)).timestamp())
    if not isinstance(payload["jti"], str) or not payload["jti"] or len(payload["jti"]) > 128:
        raise RevocationScopeError("revocation request JTI must be a non-empty string of at most 128 characters")
    if not isinstance(payload["iss"], str) or not payload["iss"]:
        raise RevocationScopeError("revocation request issuer must be a non-empty string")
    if payload["authority"] not in {"tenant", "delegation"}:
        raise RevocationScopeError("authority must be tenant or delegation")
    for name in ("iat", "exp", "effective_at"):
        if isinstance(payload[name], bool) or not isinstance(payload[name], int):
            raise RevocationScopeError(f"{name} must be an integer")
    if (
        payload["iat"] > current + 30
        or payload["exp"] <= current
        or payload["exp"] <= payload["iat"]
        or payload["exp"] - payload["iat"] > 600
    ):
        raise RevocationScopeError("revocation request is expired or has an invalid lifetime")
    if payload["effective_at"] > current + 30:
        raise RevocationScopeError("future-effective revocations are not accepted")
    subject_type, subject = payload["subject_type"], payload["subject_digest"]
    if subject_type not in SUBJECT_TYPES:
        raise RevocationScopeError("unsupported subject_type")
    if not isinstance(subject, str) or len(subject) != 64 or any(c not in "0123456789abcdef" for c in subject):
        raise RevocationScopeError("subject_digest must be lowercase SHA-256 hex")
    if not isinstance(payload["reason_code"], str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", payload["reason_code"]):
        raise RevocationScopeError("reason_code must be a lowercase identifier")
    kid = header["kid"]
    scope_digest = None
    scope_hop = None
    if payload["authority"] == "tenant":
        jwk = (tenant_authority_keys or {}).get(kid)
        if jwk is None:
            raise RevocationScopeError("signer is not a registered tenant revocation authority")
        registered_subject = (tenant_authority_subjects or {}).get(kid)
        if registered_subject is None or payload["iss"] != registered_subject:
            raise RevocationScopeError("tenant revoker issuer does not match the registered authority subject")
        if payload["scope_chain_digest"] is not None:
            raise RevocationScopeError("tenant authority requests carry no scope chain")
    elif payload["authority"] == "delegation":
        if subject_type in _TENANT_ONLY_TYPES:
            raise RevocationScopeError("only the tenant revocation authority may revoke this subject type")
        if not scope_chain or not trusted_root_keys:
            raise RevocationScopeError("delegation authority requires a verified scope chain")
        if payload["scope_chain_digest"] != scope_chain_digest(scope_chain):
            raise RevocationScopeError("scope chain does not match the signed request")
        terminal = scope_chain[-1]["payload"]
        try:
            verify_delegation_chain(
                scope_chain, trusted_root_keys=trusted_root_keys,
                expected_root_issuer=scope_chain[0]["payload"]["issuer"],
                expected_audience=min(terminal["audience"]),
                required_action=min(terminal["actions"]),
                required_resource=min(terminal["resources"]),
                now=now,
            )
        except (DelegationChainError, ValueError, KeyError, TypeError) as exc:
            raise RevocationScopeError("scope chain does not verify") from exc
        payloads = [item["payload"] for item in scope_chain]
        hops = [index for index, item in enumerate(payloads) if item["issuer"] == payload["iss"]]
        if len(hops) != 1:
            raise RevocationScopeError("revoker is not an issuer in the scope chain")
        scope_hop = hops[0]
        if scope_hop == 0:
            jwk = trusted_root_keys.get(payloads[0]["issuer_key_id"])
        else:
            jwk = payloads[scope_hop - 1]["delegatee_signing_key"]
        if jwk is None or jwk.get("kid") != kid:
            raise RevocationScopeError("request is not signed by the revoker's delegated key")
        allowed: set[str] = set()
        for index in range(scope_hop, len(scope_chain)):
            allowed.add(delegation_digest(scope_chain[index]))
            allowed.add(principal_subject_digest(payloads[index]["delegatee"]))
            allowed.add(key_subject_digest(payloads[index]["delegatee_signing_key"]))
        if subject not in allowed:
            raise RevocationScopeError("subject is outside the revoker's delegated subtree")
        scope_digest = payload["scope_chain_digest"]
    else:
        raise RevocationScopeError("authority must be tenant or delegation")
    try:
        ed25519_public_key_from_jwk(jwk).verify(signature, signing_input)
    except Exception as exc:
        raise RevocationScopeError("revocation request signature did not verify") from exc
    return VerifiedRevocationRequest(
        compact_jws=compact_jws,
        event_digest=hashlib.sha256(compact_jws.encode("ascii")).hexdigest(),
        tenant_id=tenant_id, jti=payload["jti"], revoker=payload["iss"], authority=payload["authority"],
        revoker_key_id=kid, revoker_key_thumbprint=jwk_thumbprint(jwk), subject_type=subject_type,
        subject_digest=subject, reason_code=payload["reason_code"], effective_at=payload["effective_at"],
        scope_chain_digest=scope_digest, scope_hop=scope_hop,
    )


__all__ = [
    "RevocationScopeError",
    "VerifiedRevocationRequest",
    "create_revocation_request",
    "scope_chain_digest",
    "verify_revocation_request",
]
