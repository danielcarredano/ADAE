# SPDX-License-Identifier: Apache-2.0
"""Read the service's signed not_executed call statement as ADAE's service outcome record.

Plan agreed on stafordtituss/amep#256. ADAE's expected readings were committed
first, in stafordtituss/amep f58692e (interop/cosai-ws4-pattern4/adae-expected.json).
This reader was written after them.

ADAE reads "no effect" for a call only when all five checks hold:

1. The record. A call_statement for the invocation with disposition
   not_executed. outcome_unknown and completed statements are not it.
2. The other operator's key. proof.kid names a key in keys.json with role
   observer. Its operator differs from the operator of the key that signed the
   invocation. observed_by is never used to pick or trust the key.
3. The signature. Ed25519 over the AMEP version-2 signing input verifies with
   that key. Encodings are checked strictly.
4. The binding. invocation_digest equals the SHA-256 of the RFC 8785 form of
   the signed invocation in the packet with its proof. The id alone does not bind.
5. No contradiction. The packet holds no receipt (effect) for the invocation.

Otherwise ADAE makes no claim on completion. A missing record is never read as
no effect. This reader writes its own canonical form and signing input. It runs
no AMEP code.

Alpha. One author run. Not independently reviewed.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

NO_EFFECT = "no effect"
NO_CLAIM = "no claim"

_SIG_CONTEXT = b"AMEP-v0.3"
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_SMALL_ORDER_Y = frozenset(
    {0, 1, _P - 1}
    | {
        int.from_bytes(bytes.fromhex(h), "little")
        for h in (
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        )
    }
)
_MAX_SAFE_INT = 2**53 - 1


class NotCanonical(ValueError):
    """The value has no form this reader will canonicalize."""


def _jcs(value: Any) -> str:
    # RFC 8785 for the value kinds these packets use. Floats are refused so no
    # number formatting question can change a digest.
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise NotCanonical("integer outside the I-JSON range")
        return str(value)
    if isinstance(value, float):
        raise NotCanonical("non-integer numbers are not read")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        names = sorted(value, key=lambda name: name.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(n, ensure_ascii=False) + ":" + _jcs(value[n]) for n in names) + "}"
    raise NotCanonical(f"not JSON: {type(value).__name__}")


def canonical(value: Any) -> bytes:
    return _jcs(value).encode("utf-8")


def object_digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def signing_input(obj: dict) -> bytes:
    body = canonical({k: v for k, v in obj.items() if k != "proof"})
    return _SIG_CONTEXT + b"\x00" + str(obj.get("kind", "")).encode("utf-8") + b"\x00" + body


def _point_ok(encoded: bytes) -> bool:
    if len(encoded) != 32:
        return False
    y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
    return y < _P and y not in _SMALL_ORDER_Y


def _is_hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and all(c in "0123456789abcdef" for c in value)


def _signature_ok(obj: dict, key: dict) -> bool:
    proof = obj.get("proof") or {}
    if proof.get("alg") != "Ed25519" or key.get("alg") != "Ed25519":
        return False
    if proof.get("v") != 2 or isinstance(proof.get("v"), bool):
        return False
    if not _is_hex(key.get("x"), 64) or not _is_hex(proof.get("sig"), 128):
        return False
    pub, sig = bytes.fromhex(key["x"]), bytes.fromhex(proof["sig"])
    if not (_point_ok(pub) and _point_ok(sig[:32]) and int.from_bytes(sig[32:], "little") < _L):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, signing_input(obj))
    except (InvalidSignature, ValueError, NotCanonical):
        return False
    return True


def read_outcome(packet: dict, keys: dict, invocation_id: str) -> dict:
    """Return ADAE's completion reading for one invocation in one packet."""
    invocations = [i for i in packet.get("invocations", []) if i.get("id") == invocation_id]
    if len(invocations) != 1:
        return {"adae": NO_CLAIM, "record": None, "why": "the packet does not hold exactly one such invocation"}
    invocation = invocations[0]
    invoker = keys.get((invocation.get("proof") or {}).get("kid")) or {}
    invoker_operator = invoker.get("operator")
    try:
        call_digest = object_digest(invocation)
    except NotCanonical as exc:
        return {"adae": NO_CLAIM, "record": None, "why": f"invocation not canonical: {exc}"}

    statements = [
        s
        for s in packet.get("call_statements", [])
        if s.get("invocation") == invocation_id and s.get("disposition") == "not_executed"
    ]
    if not statements:
        return {"adae": NO_CLAIM, "record": None, "why": "check 1: no not_executed statement for the call"}

    failures: list[str] = []
    for statement in statements:
        sid = statement.get("id")
        kid = (statement.get("proof") or {}).get("kid")
        key = keys.get(kid)
        if not key or "observer" not in key.get("roles", []):
            failures.append(f"{sid} check 2: key {kid} is not an observer key in keys.json")
            continue
        if not invoker_operator or not key.get("operator") or key["operator"] == invoker_operator:
            failures.append(f"{sid} check 2: key {kid} is under the invoking operator or names no operator")
            continue
        if not _signature_ok(statement, key):
            failures.append(f"{sid} check 3: signature does not verify with {kid}")
            continue
        if statement.get("invocation_digest") != call_digest:
            failures.append(f"{sid} check 4: invocation_digest is not the digest of the signed call")
            continue
        receipts = [e for e in packet.get("effects", []) if e.get("invocation") == invocation_id]
        if receipts:
            failures.append(f"{sid} check 5: the packet holds a receipt for the same call")
            continue
        return {
            "adae": NO_EFFECT,
            "record": sid,
            "why": f"not_executed signed by {kid} under {key['operator']} and bound to the signed call. No receipt.",
        }
    return {"adae": NO_CLAIM, "record": None, "why": "; ".join(failures)}
