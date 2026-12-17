"""Optional caller binding (proof of possession) for ``adae-delegation/1`` chains.

A verified delegation chain proves that authority flowed from a trusted root to
a final delegatee. It does not prove that the party presenting the chain holds
the final delegatee's private key: chains are not secret. This module adds an
opt-in challenge/response check for that gap.

1. The verifier issues a challenge (:func:`issue_caller_challenge`) holding a
   fresh nonce, its own audience, the action or tool being invoked and a short
   ``iat``/``exp`` window. The verifier keeps the nonce.
2. The caller signs the challenge with the final delegatee's Ed25519 key
   (:func:`create_caller_binding_proof`). The proof also commits to the digest
   of the final envelope and to the final delegatee principal and key id, so it
   cannot be moved onto a different chain.
3. The verifier calls :func:`verify_caller_binding`. It re-verifies the chain
   with :func:`ada_ledger.delegation.verify_delegation_chain` and then checks the
   proof signature against the final ``delegatee_signing_key``, the nonce, the
   audience, the action and the expiry with a small clock skew.

The proof uses the same encoding as delegation envelopes: an object with
exactly ``payload`` and ``signature``, where ``signature`` is the unpadded
base64url Ed25519 signature over the RFC 8785 JCS bytes of ``payload``.

This is alpha code with no independent audit. It does not check revocation,
budgets or live policy. :class:`InMemoryNonceReplayGuard` only covers a single
process; a deployment with more than one verifier instance needs a shared,
atomic nonce store.
"""
from __future__ import annotations

import base64
import binascii
import hmac
import re
import secrets
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from .canonical_json import canonicalize_json
from .delegation import DelegationChainError, delegation_digest, verify_delegation_chain

CALLER_BINDING_PROFILE = "adae-caller-binding/1"

# Error codes carried on :class:`CallerBindingError.code`.
CALLER_BINDING_MALFORMED = "caller_binding.malformed_proof"
CALLER_BINDING_CHAIN_INVALID = "caller_binding.chain_invalid"
CALLER_BINDING_CHAIN_MISMATCH = "caller_binding.chain_mismatch"
CALLER_BINDING_KEY_MISMATCH = "caller_binding.key_mismatch"
CALLER_BINDING_SIGNATURE_INVALID = "caller_binding.signature_invalid"
CALLER_BINDING_NONCE_MISMATCH = "caller_binding.nonce_mismatch"
CALLER_BINDING_AUDIENCE_MISMATCH = "caller_binding.audience_mismatch"
CALLER_BINDING_ACTION_MISMATCH = "caller_binding.action_mismatch"
CALLER_BINDING_NOT_YET_VALID = "caller_binding.not_yet_valid"
CALLER_BINDING_EXPIRED = "caller_binding.expired"
CALLER_BINDING_LIFETIME_TOO_LONG = "caller_binding.lifetime_too_long"
CALLER_BINDING_REPLAYED = "caller_binding.replayed"

CALLER_BINDING_ERROR_CODES = frozenset({
    CALLER_BINDING_MALFORMED,
    CALLER_BINDING_CHAIN_INVALID,
    CALLER_BINDING_CHAIN_MISMATCH,
    CALLER_BINDING_KEY_MISMATCH,
    CALLER_BINDING_SIGNATURE_INVALID,
    CALLER_BINDING_NONCE_MISMATCH,
    CALLER_BINDING_AUDIENCE_MISMATCH,
    CALLER_BINDING_ACTION_MISMATCH,
    CALLER_BINDING_NOT_YET_VALID,
    CALLER_BINDING_EXPIRED,
    CALLER_BINDING_LIFETIME_TOO_LONG,
    CALLER_BINDING_REPLAYED,
})

DEFAULT_CHALLENGE_TTL_SECONDS = 60
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 30
MAX_PROOF_LIFETIME_SECONDS = 300
MAX_CLOCK_SKEW_SECONDS = 300

_CHALLENGE_FIELDS = frozenset({"profile", "nonce", "aud", "action", "iat", "exp"})
_PROOF_FIELDS = _CHALLENGE_FIELDS | {"chain_digest", "delegatee", "delegatee_key_id"}
_NONCE_RE = re.compile(r"[A-Za-z0-9_-]{22,128}")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")


class CallerBindingError(ValueError):
    """A caller binding proof was rejected. ``code`` is a stable error code."""

    def __init__(self, code: str, message: str) -> None:
        if code not in CALLER_BINDING_ERROR_CODES:
            raise ValueError(f"unknown caller binding error code: {code}")
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class VerifiedCallerBinding:
    """The presenter of a verified chain proved possession of its final delegatee key."""

    delegation_ids: tuple[str, ...]
    delegatee: str
    delegatee_key_id: str
    chain_digest: str
    nonce: str
    audience: str
    action: str
    issued_at: int
    expires_at: int

    def evidence(self) -> dict[str, Any]:
        return {
            "profile": CALLER_BINDING_PROFILE,
            "delegation_ids": list(self.delegation_ids),
            "delegatee": self.delegatee,
            "delegatee_key_id": self.delegatee_key_id,
            "chain_digest": self.chain_digest,
            "audience": self.audience,
            "action": self.action,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }


class NonceReplayGuard(Protocol):
    def consume(self, nonce: str, *, expires_at: int, now: int) -> bool:
        """Atomically record ``nonce``. Return False if it was already used."""
        ...


class InMemoryNonceReplayGuard:
    """Single-process, thread-safe one-time nonce store (tests and development).

    It forgets everything on restart and is not shared between processes or
    hosts. Production deployments with more than one verifier instance need a
    shared store with an atomic insert-if-absent, such as a database unique
    constraint. When full it fails closed and rejects new nonces.
    """

    def __init__(self, *, max_entries: int = 100_000) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        self._max_entries = max_entries
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)

    def consume(self, nonce: str, *, expires_at: int, now: int) -> bool:
        with self._lock:
            if len(self._seen) >= self._max_entries:
                self._seen = {n: exp for n, exp in self._seen.items() if exp > now}
            if nonce in self._seen:
                return False
            if len(self._seen) >= self._max_entries:
                return False
            self._seen[nonce] = expires_at
            return True


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _epoch(now: datetime | None) -> int:
    current = now or datetime.now(UTC)
    if not isinstance(current, datetime) or current.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    return int(current.timestamp())


def _non_empty(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 2**53 - 1


def issue_caller_challenge(
    *,
    audience: str,
    action: str,
    now: datetime | None = None,
    ttl_seconds: int = DEFAULT_CHALLENGE_TTL_SECONDS,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Create a verifier challenge. The verifier must keep ``nonce`` to check the proof."""
    _non_empty(audience, "audience")
    _non_empty(action, "action")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) \
            or not 1 <= ttl_seconds <= MAX_PROOF_LIFETIME_SECONDS:
        raise ValueError(f"ttl_seconds must be between 1 and {MAX_PROOF_LIFETIME_SECONDS}")
    value = secrets.token_urlsafe(24) if nonce is None else nonce
    if not isinstance(value, str) or not _NONCE_RE.fullmatch(value):
        raise ValueError("nonce must be 22..128 base64url characters")
    issued = _epoch(now)
    return {
        "profile": CALLER_BINDING_PROFILE, "nonce": value, "aud": audience,
        "action": action, "iat": issued, "exp": issued + ttl_seconds,
    }


def _final_payload(chain: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]:
    if not isinstance(chain, Sequence) or isinstance(chain, (str, bytes)) or not chain:
        raise ValueError("chain must be a non-empty sequence of envelopes")
    final = chain[-1]
    if not isinstance(final, Mapping) or not isinstance(final.get("payload"), Mapping):
        raise TypeError("final envelope must contain a payload")
    return final["payload"]


def create_caller_binding_proof(
    challenge: Mapping[str, Any],
    *,
    chain: Sequence[Mapping[str, Any]],
    private_key: Any,
) -> dict[str, Any]:
    """Sign ``challenge`` with the final delegatee key (caller side).

    ``private_key`` is anything with ``sign(bytes) -> bytes`` for Ed25519, such
    as ``Ed25519PrivateKey`` or an :class:`ada_ledger.signing.Ed25519Signer`.
    """
    if not isinstance(challenge, Mapping) or set(challenge) != _CHALLENGE_FIELDS:
        raise ValueError("challenge must contain exactly profile, nonce, aud, action, iat and exp")
    final = _final_payload(chain)
    key = final.get("delegatee_signing_key")
    if not isinstance(key, Mapping):
        raise TypeError("final envelope has no delegatee_signing_key")
    payload = dict(challenge)
    payload.update({
        "chain_digest": delegation_digest(chain[-1]),
        "delegatee": final.get("delegatee"),
        "delegatee_key_id": key.get("kid"),
    })
    return {"payload": payload, "signature": _b64u(private_key.sign(canonicalize_json(payload)))}


def _decode_signature(value: Any) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{86}", value):
        raise CallerBindingError(CALLER_BINDING_MALFORMED, "proof signature must be 64 bytes of unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "==")
    except (binascii.Error, ValueError) as exc:
        raise CallerBindingError(CALLER_BINDING_MALFORMED, "proof signature is not base64url") from exc
    if len(raw) != 64 or _b64u(raw) != value:
        raise CallerBindingError(CALLER_BINDING_MALFORMED, "proof signature is non-canonical")
    return raw


def _parse_proof(proof: Any) -> tuple[dict[str, Any], bytes]:
    if not isinstance(proof, Mapping) or set(proof) != {"payload", "signature"}:
        raise CallerBindingError(CALLER_BINDING_MALFORMED, "proof must contain exactly payload and signature")
    payload = proof["payload"]
    if not isinstance(payload, Mapping) or set(payload) != _PROOF_FIELDS:
        raise CallerBindingError(CALLER_BINDING_MALFORMED, "proof payload has missing or unknown fields")
    payload = dict(payload)
    if payload["profile"] != CALLER_BINDING_PROFILE:
        raise CallerBindingError(CALLER_BINDING_MALFORMED, "unsupported caller binding profile")
    for field in ("aud", "action", "delegatee", "delegatee_key_id"):
        if not isinstance(payload[field], str) or not payload[field]:
            raise CallerBindingError(CALLER_BINDING_MALFORMED, f"proof {field} must be a non-empty string")
    if not isinstance(payload["nonce"], str) or not _NONCE_RE.fullmatch(payload["nonce"]):
        raise CallerBindingError(CALLER_BINDING_MALFORMED, "proof nonce must be 22..128 base64url characters")
    if not isinstance(payload["chain_digest"], str) or not _DIGEST_RE.fullmatch(payload["chain_digest"]):
        raise CallerBindingError(CALLER_BINDING_MALFORMED, "proof chain_digest must be a SHA-256 hex digest")
    if not _int(payload["iat"]) or not _int(payload["exp"]):
        raise CallerBindingError(CALLER_BINDING_MALFORMED, "proof iat and exp must be non-negative integers")
    return payload, _decode_signature(proof["signature"])


def verify_caller_binding(
    chain: Sequence[Mapping[str, Any]],
    proof: Mapping[str, Any],
    *,
    expected_nonce: str,
    audience: str,
    action: str,
    trusted_root_keys: Mapping[str, Mapping[str, Any]],
    expected_root_issuer: str,
    required_resource: str,
    now: datetime | None = None,
    max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    max_lifetime_seconds: int = MAX_PROOF_LIFETIME_SECONDS,
    replay_guard: NonceReplayGuard | None = None,
    max_chain_length: int = 16,
) -> VerifiedCallerBinding:
    """Verify ``chain`` and prove its presenter holds the final delegatee key.

    The chain is always verified here with ``audience`` as the expected audience
    and ``action`` as the required action, so an unverified or tampered chain
    can never pass. Then the proof must be signed by the final
    ``delegatee_signing_key``, commit to the final envelope digest, carry
    ``expected_nonce``, ``audience`` and ``action``, and be inside ``iat``/``exp``
    allowing ``max_clock_skew_seconds``. If ``replay_guard`` is given the nonce
    is consumed only after every other check passes.

    Raises :class:`CallerBindingError` with a stable ``code``. Raises
    ``ValueError`` for invalid verifier configuration.
    """
    _non_empty(expected_nonce, "expected_nonce")
    _non_empty(audience, "audience")
    _non_empty(action, "action")
    if isinstance(max_clock_skew_seconds, bool) or not isinstance(max_clock_skew_seconds, int) \
            or not 0 <= max_clock_skew_seconds <= MAX_CLOCK_SKEW_SECONDS:
        raise ValueError(f"max_clock_skew_seconds must be between 0 and {MAX_CLOCK_SKEW_SECONDS}")
    if isinstance(max_lifetime_seconds, bool) or not isinstance(max_lifetime_seconds, int) \
            or not 1 <= max_lifetime_seconds <= MAX_PROOF_LIFETIME_SECONDS:
        raise ValueError(f"max_lifetime_seconds must be between 1 and {MAX_PROOF_LIFETIME_SECONDS}")
    current = now or datetime.now(UTC)
    now_epoch = _epoch(current)

    payload, signature = _parse_proof(proof)

    try:
        delegation_ids = verify_delegation_chain(
            chain, trusted_root_keys=trusted_root_keys, expected_root_issuer=expected_root_issuer,
            expected_audience=audience, required_action=action, required_resource=required_resource,
            now=current, max_chain_length=max_chain_length,
        )
    except DelegationChainError as exc:
        raise CallerBindingError(CALLER_BINDING_CHAIN_INVALID, f"delegation chain rejected: {exc}") from exc

    final = dict(chain[-1]["payload"])
    delegatee_key = final["delegatee_signing_key"]
    if not hmac.compare_digest(payload["chain_digest"], delegation_digest(chain[-1])):
        raise CallerBindingError(CALLER_BINDING_CHAIN_MISMATCH, "proof does not commit to this chain")
    if payload["delegatee"] != final["delegatee"]:
        raise CallerBindingError(CALLER_BINDING_CHAIN_MISMATCH, "proof names a different final delegatee")
    if payload["delegatee_key_id"] != delegatee_key["kid"]:
        raise CallerBindingError(CALLER_BINDING_KEY_MISMATCH, "proof names a key other than the final delegatee key")

    from .trust import ed25519_public_key_from_jwk

    try:
        ed25519_public_key_from_jwk(delegatee_key).verify(signature, canonicalize_json(payload))
    except Exception as exc:
        raise CallerBindingError(
            CALLER_BINDING_SIGNATURE_INVALID, "proof is not signed by the final delegatee key") from exc

    if not hmac.compare_digest(payload["nonce"].encode("ascii"), expected_nonce.encode("utf-8")):
        raise CallerBindingError(CALLER_BINDING_NONCE_MISMATCH, "proof nonce does not match the issued challenge")
    if payload["aud"] != audience:
        raise CallerBindingError(CALLER_BINDING_AUDIENCE_MISMATCH, "proof audience does not match this verifier")
    if payload["action"] != action:
        raise CallerBindingError(CALLER_BINDING_ACTION_MISMATCH, "proof action does not match the requested action")

    iat, exp = payload["iat"], payload["exp"]
    if exp <= iat or exp - iat > max_lifetime_seconds:
        raise CallerBindingError(CALLER_BINDING_LIFETIME_TOO_LONG, "proof lifetime is empty or too long")
    if iat > now_epoch + max_clock_skew_seconds:
        raise CallerBindingError(CALLER_BINDING_NOT_YET_VALID, "proof is issued in the future")
    if exp + max_clock_skew_seconds <= now_epoch:
        raise CallerBindingError(CALLER_BINDING_EXPIRED, "proof has expired")

    if replay_guard is not None and not replay_guard.consume(
            payload["nonce"], expires_at=exp + max_clock_skew_seconds, now=now_epoch):
        raise CallerBindingError(CALLER_BINDING_REPLAYED, "proof nonce was already used")

    return VerifiedCallerBinding(
        delegation_ids=delegation_ids, delegatee=final["delegatee"], delegatee_key_id=delegatee_key["kid"],
        chain_digest=payload["chain_digest"], nonce=payload["nonce"], audience=audience, action=action,
        issued_at=iat, expires_at=exp,
    )


__all__ = [
    "CALLER_BINDING_ACTION_MISMATCH",
    "CALLER_BINDING_AUDIENCE_MISMATCH",
    "CALLER_BINDING_CHAIN_INVALID",
    "CALLER_BINDING_CHAIN_MISMATCH",
    "CALLER_BINDING_ERROR_CODES",
    "CALLER_BINDING_EXPIRED",
    "CALLER_BINDING_KEY_MISMATCH",
    "CALLER_BINDING_LIFETIME_TOO_LONG",
    "CALLER_BINDING_MALFORMED",
    "CALLER_BINDING_NONCE_MISMATCH",
    "CALLER_BINDING_NOT_YET_VALID",
    "CALLER_BINDING_PROFILE",
    "CALLER_BINDING_REPLAYED",
    "CALLER_BINDING_SIGNATURE_INVALID",
    "CallerBindingError",
    "InMemoryNonceReplayGuard",
    "NonceReplayGuard",
    "VerifiedCallerBinding",
    "create_caller_binding_proof",
    "issue_caller_challenge",
    "verify_caller_binding",
]
