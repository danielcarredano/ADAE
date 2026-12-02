"""Signed action receipts and signed evidence bundles (independent provenance).

Every accepted action gets an ``adae-receipt+jws`` (EdDSA over JCS) signed by
the deployment's receipt key (local or AWS KMS through the signer interface).
Its RFC 6962 leaf — ``JCS({"action_digest","kind","receipt_digest","tenant_id"})``
— is appended to the tenant transparency log in the same database
transaction as acceptance. Evidence bundles exported later are signed by the
same key and carry an inclusion proof against a witness-cosigned checkpoint,
so a verifier needs nothing from the operator except public keys.
"""
from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from typing import Any

from .canonical_json import canonicalize_json
from .trust import ed25519_public_key_from_jwk

RECEIPT_TYP = "adae-receipt+jws"
RECEIPT_PROFILE = "adae-action-receipt/1"
EVIDENCE_TYP = "adae-evidence+jws"
LEAF_KIND_RECEIPT = "adae-action-receipt"


class ReceiptError(ValueError):
    """A receipt or signed evidence object failed verification."""


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if _b64(raw) != value:
        raise ReceiptError("non-canonical base64url")
    return raw


def sign_jws(payload: Mapping[str, Any], signer: Any, typ: str) -> str:
    if getattr(signer, "algorithm", None) != "EdDSA":
        raise ReceiptError("receipt signer must be Ed25519 (EdDSA)")
    header = {"alg": "EdDSA", "kid": signer.kid, "typ": typ}
    signing_input = f"{_b64(canonicalize_json(header))}.{_b64(canonicalize_json(dict(payload)))}"
    signature = signer.sign(signing_input.encode("ascii"))
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ReceiptError("signer did not return a 64-byte Ed25519 signature")
    return f"{signing_input}.{_b64(signature)}"


def verify_jws(compact: str, public_jwk: Mapping[str, Any], typ: str) -> dict[str, Any]:
    if not isinstance(compact, str) or compact.count(".") != 2 or len(compact) > 1 << 20:
        raise ReceiptError("expected a compact JWS")
    h, p, s = compact.split(".")
    try:
        header, payload, signature = json.loads(_unb64(h)), json.loads(_unb64(p)), _unb64(s)
    except (ValueError, json.JSONDecodeError) as exc:
        raise ReceiptError("JWS is malformed") from exc
    if header != {"alg": "EdDSA", "kid": public_jwk.get("kid"), "typ": typ}:
        raise ReceiptError("JWS header must be exactly alg=EdDSA, the trusted kid and the expected typ")
    if canonicalize_json(header) != _unb64(h) or canonicalize_json(payload) != _unb64(p):
        raise ReceiptError("JWS segments must be JCS-encoded")
    try:
        ed25519_public_key_from_jwk(public_jwk).verify(signature, f"{h}.{p}".encode("ascii"))
    except Exception as exc:
        raise ReceiptError("JWS signature did not verify") from exc
    if not isinstance(payload, dict):
        raise ReceiptError("JWS payload must be an object")
    return payload


def receipt_payload(*, tenant_id: str, action_record: Mapping[str, Any], chain_digests: list[str], consumer_id: str,
                    verification_digest: str, epoch: int | None, issued_at: int, log_origin: str,
                    binding_digest: str | None = None) -> dict[str, Any]:
    return {
        "profile": RECEIPT_PROFILE,
        "log_origin": log_origin,
        "tenant_id": tenant_id,
        "action_jti": action_record["jti"],
        "action_digest": action_record["action_digest"],
        "previous_action_digest": action_record.get("previous_action_digest"),
        "delegation_digests": list(chain_digests),
        "delegatee": action_record["agent_id"],
        "consumer_id": consumer_id,
        "verification_digest": verification_digest,
        "request_binding_digest": binding_digest,
        "revocation_epoch": epoch,
        "issued_at": issued_at,
    }


def receipt_digest(receipt_jws: str) -> str:
    return hashlib.sha256(receipt_jws.encode("ascii")).hexdigest()


def receipt_leaf_text(*, tenant_id: str, action_digest: str, receipt_jws: str) -> str:
    return canonicalize_json({
        "action_digest": action_digest, "kind": LEAF_KIND_RECEIPT,
        "receipt_digest": receipt_digest(receipt_jws), "tenant_id": tenant_id,
    }).decode("utf-8")


def verify_receipt(receipt_jws: str, public_jwk: Mapping[str, Any]) -> dict[str, Any]:
    payload = verify_jws(receipt_jws, public_jwk, RECEIPT_TYP)
    if payload.get("profile") != RECEIPT_PROFILE:
        raise ReceiptError("unsupported receipt profile")
    return payload


__all__ = [
    "EVIDENCE_TYP",
    "LEAF_KIND_RECEIPT",
    "RECEIPT_PROFILE",
    "RECEIPT_TYP",
    "ReceiptError",
    "receipt_digest",
    "receipt_leaf_text",
    "receipt_payload",
    "sign_jws",
    "verify_jws",
    "verify_receipt",
]
