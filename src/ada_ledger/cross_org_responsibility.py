"""Cross-organization responsibility statements (SCITT-aligned COSE_Sign).

When a delegation hop crosses an organization boundary, both organizations
sign one *responsibility statement* bound to the exact hop digest and to
hashed, versioned terms. The statement is a COSE_Sign (RFC 9052, tag 98)
object: one payload, two ``COSE_Signature`` entries (EdDSA, alg -8), one per
organization key. This follows IETF SCITT "signed statement" conventions:
the protected header carries the content type and CWT claims (label 15) with
``iss`` (delegator organization) and ``sub`` (the hop digest), and the payload
is the RFC 8785 JCS JSON document below. Verifiers need only the two
organizations' public keys.

Legacy wire identifiers: the profile string ``adae-liability-statement/1``,
the content type ``application/vnd.adae.liability-statement+json`` and the
payload field ``liability_cap_minor`` are frozen parts of the signed format.
They sit inside the signed bytes of the published conformance vectors and of
any statement a deployment has already stored, so they are kept unchanged and
documented as legacy identifiers. Only Python names and prose use the
"responsibility" wording. ``ada_ledger.liability`` remains as a deprecated
alias module for the 0.21 names.

Code is not a legal instrument. The statement proves *who agreed to which
terms digest for which hop*; whether that has any legal effect depends on the
referenced agreement and must be reviewed by counsel (see
``docs/design/06-cross-org-responsibility.md``).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .canonical_json import canonicalize_json
from .trust import ed25519_public_key_from_jwk, jwk_thumbprint

# Frozen legacy wire identifiers (signed into existing statements); see the module docstring.
PROFILE = "adae-liability-statement/1"
CONTENT_TYPE = "application/vnd.adae.liability-statement+json"
COSE_SIGN_TAG = 98
ALG_EDDSA = -8


class ResponsibilityStatementError(ValueError):
    """A cross-org responsibility statement is malformed, unsigned or not bound to the hop."""


# --------------------------------------------------------------------------- minimal deterministic CBOR (RFC 8949 §4.2)


def _head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([major << 5 | value])
    for limit, code, fmt in ((0xFF, 24, ">B"), (0xFFFF, 25, ">H"), (0xFFFFFFFF, 26, ">I"), (0xFFFFFFFFFFFFFFFF, 27, ">Q")):
        if value <= limit:
            return bytes([major << 5 | code]) + struct.pack(fmt, value)
    raise ResponsibilityStatementError("CBOR integer too large")


def cbor_encode(value: Any) -> bytes:
    if isinstance(value, bool) or value is None:
        return bytes([0xF5 if value is True else 0xF4 if value is False else 0xF6])
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b"".join(cbor_encode(item) for item in value)
    if isinstance(value, dict):
        items = sorted((cbor_encode(k), cbor_encode(v)) for k, v in value.items())
        return _head(5, len(items)) + b"".join(k + v for k, v in items)
    if isinstance(value, Tagged):
        return _head(6, value.tag) + cbor_encode(value.value)
    raise ResponsibilityStatementError(f"cannot CBOR-encode {type(value).__name__}")


@dataclass(frozen=True)
class Tagged:
    tag: int
    value: Any


def cbor_decode(data: bytes) -> Any:
    value, offset = _decode(data, 0, 0)
    if offset != len(data):
        raise ResponsibilityStatementError("trailing bytes after CBOR item")
    if cbor_encode(value) != data:
        raise ResponsibilityStatementError("CBOR is not in deterministic encoding")
    return value


def _decode(data: bytes, offset: int, depth: int) -> tuple[Any, int]:
    if depth > 16 or offset >= len(data):
        raise ResponsibilityStatementError("truncated or too deeply nested CBOR")
    initial = data[offset]
    major, info = initial >> 5, initial & 0x1F
    offset += 1
    if major == 7:
        if info in (20, 21, 22):
            return {20: False, 21: True, 22: None}[info], offset
        raise ResponsibilityStatementError("unsupported CBOR simple value")
    if info < 24:
        value = info
    elif info in (24, 25, 26, 27):
        size = 1 << (info - 24)
        if offset + size > len(data):
            raise ResponsibilityStatementError("truncated CBOR")
        value = int.from_bytes(data[offset:offset + size], "big")
        offset += size
    else:
        raise ResponsibilityStatementError("indefinite-length CBOR is not allowed")
    if major == 0:
        return value, offset
    if major == 1:
        return -1 - value, offset
    if major in (2, 3):
        if offset + value > len(data):
            raise ResponsibilityStatementError("truncated CBOR string")
        raw = data[offset:offset + value]
        return (raw if major == 2 else raw.decode("utf-8")), offset + value
    if major == 4:
        items = []
        for _ in range(value):
            item, offset = _decode(data, offset, depth + 1)
            items.append(item)
        return items, offset
    if major == 5:
        result = {}
        for _ in range(value):
            key, offset = _decode(data, offset, depth + 1)
            item, offset = _decode(data, offset, depth + 1)
            if key in result:
                raise ResponsibilityStatementError("duplicate CBOR map key")
            result[key] = item
        return result, offset
    item, offset = _decode(data, offset, depth + 1)
    return Tagged(value, item), offset


# --------------------------------------------------------------------------- statement


@dataclass(frozen=True, slots=True)
class VerifiedResponsibilityStatement:
    statement: bytes
    statement_digest: str
    payload: dict[str, Any]
    payload_text: str
    hop_index: int
    hop_digest: str


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if _b64(raw) != value:
        raise ResponsibilityStatementError("non-canonical base64url")
    return raw


def terms_digest(terms_document: bytes) -> str:
    return hashlib.sha256(terms_document).hexdigest()


def statement_payload(
    *, tenant_id: str, hop_index: int, hop_digest: str, delegator: Mapping[str, str], delegatee: Mapping[str, str],
    terms_id: str, terms_version: str, terms_digest_hex: str, liability_cap_minor: int, currency: str,
    jurisdiction: str, effective_at: int, expires_at: int,
) -> dict[str, Any]:
    return {
        "profile": PROFILE, "tenant_id": tenant_id, "hop_index": hop_index, "hop_digest": hop_digest,
        "delegator": dict(delegator), "delegatee": dict(delegatee),
        "terms": {"id": terms_id, "version": terms_version, "digest": terms_digest_hex},
        "liability_cap_minor": liability_cap_minor, "currency": currency, "jurisdiction": jurisdiction,
        "effective_at": effective_at, "expires_at": expires_at,
    }


def _body_protected(payload: Mapping[str, Any]) -> bytes:
    return cbor_encode({3: CONTENT_TYPE, 15: {1: payload["delegator"]["organization_id"], 2: payload["hop_digest"]}})


def _sig_structure(body_protected: bytes, sign_protected: bytes, payload: bytes) -> bytes:
    return cbor_encode(["Signature", body_protected, sign_protected, b"", payload])


def sign_responsibility_statement(payload: Mapping[str, Any], *, delegator_signer: Any, delegatee_signer: Any) -> str:
    """COSE_Sign with both organizations' signatures; returned as base64url."""
    content = canonicalize_json(dict(payload))
    body_protected = _body_protected(payload)
    signatures = []
    for signer in (delegator_signer, delegatee_signer):
        sign_protected = cbor_encode({1: ALG_EDDSA, 4: signer.kid.encode()})
        signature = signer.sign(_sig_structure(body_protected, sign_protected, content))
        signatures.append([sign_protected, {}, signature])
    return _b64(cbor_encode(Tagged(COSE_SIGN_TAG, [body_protected, {}, content, signatures])))


_HEX = re.compile(r"[0-9a-f]{64}")


def verify_responsibility_statement(
    statement_b64: str,
    *,
    tenant_id: str,
    hop_index: int,
    hop_digest: str,
    delegator_principal: str,
    delegatee_principal: str,
    delegator_org: str,
    delegatee_org: str,
    delegator_org_keys: Mapping[str, Mapping[str, Any]],
    delegatee_org_keys: Mapping[str, Mapping[str, Any]],
    registered_terms: Mapping[tuple[str, str], str],
    currency: str,
    now: int,
) -> VerifiedResponsibilityStatement:
    """Verify both organization signatures and the binding to one exact hop."""
    try:
        raw = _unb64(statement_b64)
        if len(raw) > 32768:
            raise ResponsibilityStatementError("statement too large")
        decoded = cbor_decode(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ResponsibilityStatementError("statement is not deterministic COSE_Sign CBOR") from exc
    if not isinstance(decoded, Tagged) or decoded.tag != COSE_SIGN_TAG or not isinstance(decoded.value, list) \
            or len(decoded.value) != 4:
        raise ResponsibilityStatementError("statement must be a tagged COSE_Sign")
    body_protected, unprotected, content, signatures = decoded.value
    if not isinstance(body_protected, bytes) or unprotected != {} or not isinstance(content, bytes) \
            or not isinstance(signatures, list) or len(signatures) != 2:
        raise ResponsibilityStatementError("COSE_Sign must carry a protected header, a payload and exactly two signatures")
    try:
        payload = json.loads(content)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ResponsibilityStatementError("statement payload is not JSON") from exc
    if not isinstance(payload, dict) or canonicalize_json(payload) != content:
        raise ResponsibilityStatementError("statement payload must be JCS JSON")
    expected_keys = {"profile", "tenant_id", "hop_index", "hop_digest", "delegator", "delegatee", "terms",
                     "liability_cap_minor", "currency", "jurisdiction", "effective_at", "expires_at"}
    if set(payload) != expected_keys or payload["profile"] != PROFILE:
        raise ResponsibilityStatementError("statement payload has missing or unknown fields")
    if body_protected != _body_protected(payload):
        raise ResponsibilityStatementError("protected header does not match the statement issuer and hop")
    if (payload["tenant_id"], payload["hop_index"], payload["hop_digest"]) != (tenant_id, hop_index, hop_digest):
        raise ResponsibilityStatementError("statement is not bound to this exact hop")
    parties = (payload["delegator"], payload["delegatee"])
    if any(not isinstance(item, dict) or set(item) != {"principal", "organization_id", "key_thumbprint"} for item in parties):
        raise ResponsibilityStatementError("statement parties are malformed")
    if (payload["delegator"]["principal"], payload["delegator"]["organization_id"]) != (delegator_principal, delegator_org) \
            or (payload["delegatee"]["principal"], payload["delegatee"]["organization_id"]) != (delegatee_principal, delegatee_org):
        raise ResponsibilityStatementError("statement parties do not match the hop and the organization registry")
    terms = payload["terms"]
    if not isinstance(terms, dict) or set(terms) != {"id", "version", "digest"} or not _HEX.fullmatch(str(terms["digest"])):
        raise ResponsibilityStatementError("terms must be id, version and a SHA-256 digest")
    if registered_terms.get((terms["id"], terms["version"])) != terms["digest"]:
        raise ResponsibilityStatementError("terms version is not registered or its digest differs")
    cap = payload["liability_cap_minor"]
    if isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
        raise ResponsibilityStatementError("liability cap must be a non-negative integer")
    if payload["currency"] != currency or not isinstance(payload["jurisdiction"], str) or not payload["jurisdiction"]:
        raise ResponsibilityStatementError("currency must match the hop and jurisdiction is required")
    effective, expires = payload["effective_at"], payload["expires_at"]
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (effective, expires)) or not effective <= now < expires:
        raise ResponsibilityStatementError("statement is not in effect")
    signers = []
    for index, (entry, keys, party) in enumerate(zip(signatures, (delegator_org_keys, delegatee_org_keys), parties, strict=True)):
        if not isinstance(entry, list) or len(entry) != 3 or entry[1] != {} or not isinstance(entry[2], bytes):
            raise ResponsibilityStatementError("malformed COSE_Signature")
        sign_protected = entry[0]
        header = cbor_decode(sign_protected) if isinstance(sign_protected, bytes) else None
        if not isinstance(header, dict) or set(header) != {1, 4} or header[1] != ALG_EDDSA or not isinstance(header[4], bytes):
            raise ResponsibilityStatementError("COSE_Signature must be EdDSA (-8) with a kid")
        jwk = keys.get(header[4].decode("utf-8", "replace"))
        if jwk is None:
            raise ResponsibilityStatementError(f"signature {index} is not by an active key of its organization")
        if jwk_thumbprint(jwk) != party["key_thumbprint"]:
            raise ResponsibilityStatementError("signing key differs from the key named in the statement")
        try:
            ed25519_public_key_from_jwk(jwk).verify(entry[2], _sig_structure(body_protected, sign_protected, content))
        except Exception as exc:
            raise ResponsibilityStatementError(f"organization signature {index} did not verify") from exc
        signers.append(jwk_thumbprint(jwk))
    if signers[0] == signers[1] or delegator_org == delegatee_org:
        raise ResponsibilityStatementError("a cross-org statement needs two distinct organizations and keys")
    return VerifiedResponsibilityStatement(raw, hashlib.sha256(raw).hexdigest(), payload, content.decode("utf-8"),
                                      hop_index, hop_digest)


__all__ = [
    "CONTENT_TYPE",
    "PROFILE",
    "ResponsibilityStatementError",
    "Tagged",
    "VerifiedResponsibilityStatement",
    "cbor_decode",
    "cbor_encode",
    "sign_responsibility_statement",
    "statement_payload",
    "terms_digest",
    "verify_responsibility_statement",
]
