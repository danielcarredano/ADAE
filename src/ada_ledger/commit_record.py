"""Signed commit records (``adae-commit/1``) and commit-versus-revocation ordering.

Status: alpha, draft profile. See docs/commit-record-v1.md.

ADAE judges a delegation chain and its revocation state when an enforcement
point receives an action. That says nothing about when the effect was
committed. A commit record is signed by the party that committed the effect
(for example the resource server), not by the agent. It binds the exact
delegation chain and invocation by digest and states the committing party's
own time with a precision or with ``null`` when it states none. It may name a
transparency log, and an inclusion proof for the signed record can travel
beside it.

``order_commit_against_revocation`` places a verified commit against the
revocation of one hop of its chain. It answers ``commit_before_revocation``,
``commit_after_revocation`` or ``unresolved``:

1. Log order works in one direction only. A commit record can only be signed
   and logged after its commit. When the commit record and the revocation are
   both proven included in the same log and the commit record has the lower
   index then the commit came first. No clock is consulted. A commit record
   with the higher index places nothing. It may have been signed long after
   the commit. The verifier goes on to rule 2.
2. Otherwise the two precision windows decide. They decide only when both are
   stated and they do not overlap. Touching windows do not decide. A commit
   record with ``time_precision_ms`` of ``null`` has no window.
3. Otherwise the order is ``unresolved`` with ``need`` set to ``ordering``.
   ADAE never guesses.

Every malformed record, bad signature, binding mismatch, untrusted key or
inclusion proof that does not verify raises ``CommitRecordError``. Callers
that need a yes or no answer must treat ``unresolved`` as not authorized.

This module does not change ``adae-delegation/1`` or ``adae-delegation/2``.
"""
from __future__ import annotations

import base64
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .canonical_json import canonicalize_json, sha256_json
from .transparency import leaf_hash, verify_inclusion_proof

COMMIT_RECORD_VERSION = "adae-commit/1"
MAX_PRECISION_MS = 3_600_000
MAX_CHAIN_DIGESTS = 64
_SAFE_INT = 2**53 - 1
_HEX64 = re.compile(r"[0-9a-f]{64}")

_FIELDS = frozenset({
    "version", "id", "chain_digests", "invocation_digest", "effect_id", "action",
    "resource", "outcome", "committer", "committer_key_id", "committed_at_ms",
    "time_precision_ms", "log_id",
})
_OUTCOMES = frozenset({"committed"})


class CommitRecordError(ValueError):
    """A commit record, its binding, or ordering evidence is invalid."""


class CommitOrder(str, Enum):
    """Where the commit falls relative to the hop revocation."""

    BEFORE = "commit_before_revocation"
    AFTER = "commit_after_revocation"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True, slots=True)
class LogHead:
    """A log head the caller already verified (signature and witness quorum).

    Use ``tlog.verify_checkpoint`` or ``transparency.verify_witness_checkpoint``
    first. This module only checks inclusion against the head it is given.
    """

    log_id: str
    tree_size: int
    root_hash: str


@dataclass(frozen=True, slots=True)
class LogInclusion:
    """An unsigned inclusion proof that travels beside a signed record.

    The leaf is ``transparency.leaf_hash`` of the complete record:
    SHA-256 over 0x00 and the RFC 8785 JCS bytes.
    """

    log_id: str
    leaf_index: int
    tree_size: int
    proof: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class HopRevocation:
    """A revocation of one hop that the caller already verified.

    ``precision_ms`` comes from the verifier's own trust configuration for the
    revocation source. It never comes from the record or the packet.
    """

    subject_digest: str
    effective_at: int
    precision_ms: int
    record: Mapping[str, Any] | None = None
    inclusion: LogInclusion | None = None


@dataclass(frozen=True, slots=True)
class VerifiedCommit:
    payload: Mapping[str, Any]
    digest: str
    leaf_hash: str


@dataclass(frozen=True, slots=True)
class CommitOrdering:
    """The order and the evidence it rests on.

    ``need`` names the missing evidence. It is ``"ordering"`` when the order is
    ``unresolved`` and ``None`` otherwise. ``commit_window_ms`` is ``None``
    when the commit record states no precision.
    """

    order: CommitOrder
    basis: str | None
    reason: str
    commit_window_ms: tuple[int, int] | None
    revocation_window_ms: tuple[int, int]
    commit_log_index: int | None = None
    revocation_log_index: int | None = None
    need: str | None = None


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_signature(value: Any) -> bytes:
    if not isinstance(value, str) or not value:
        raise CommitRecordError("signature must be a non-empty base64url string")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception as exc:
        raise CommitRecordError("signature is not valid base64url") from exc
    if _encode(raw) != value or len(raw) != 64:
        raise CommitRecordError("non-canonical base64url signature or invalid length")
    return raw


def _public_key(jwk: Any):
    if not isinstance(jwk, Mapping) or set(jwk) != {"kty", "crv", "kid", "x"}:
        raise CommitRecordError("committer JWK must contain exactly kty, crv, kid, and x")
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise CommitRecordError("committer key must be an Ed25519 OKP JWK")
    x = jwk.get("x")
    if not isinstance(x, str) or not x:
        raise CommitRecordError("committer JWK x must be a non-empty string")
    try:
        raw = base64.urlsafe_b64decode(x + "=" * ((4 - len(x) % 4) % 4))
    except Exception as exc:
        raise CommitRecordError("committer JWK x is not base64url") from exc
    if _encode(raw) != x or len(raw) != 32:
        raise CommitRecordError("committer JWK x is not a canonical 32-byte key")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        return Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise CommitRecordError("invalid Ed25519 committer key") from exc


def _string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise CommitRecordError(f"{field} must be a non-empty string")
    return value


def _integer(value: Any, field: str, *, maximum: int = _SAFE_INT) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > maximum:
        raise CommitRecordError(f"{field} must be an integer from 0 to {maximum}")
    return value


def _hex64(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise CommitRecordError(f"{field} must be lowercase SHA-256 hex")
    return value


def commit_record_digest(envelope: Mapping[str, Any]) -> str:
    """Digest of the complete signed envelope, including its signature."""
    return sha256_json(dict(envelope))


def sign_commit_record(payload: Mapping[str, Any], private_key: Any) -> dict[str, Any]:
    """Sign a commit payload with Ed25519 over RFC 8785 JCS bytes."""
    signature = private_key.sign(canonicalize_json(dict(payload)))
    return {"payload": dict(payload), "signature": _encode(signature)}


def delegatee_keys(chain: Sequence[Mapping[str, Any]]) -> tuple[Mapping[str, Any], ...]:
    """Return each hop's ``delegatee_signing_key``: the keys of the agents."""
    keys = []
    for envelope in chain:
        payload = envelope.get("payload") if isinstance(envelope, Mapping) else None
        key = payload.get("delegatee_signing_key") if isinstance(payload, Mapping) else None
        if not isinstance(key, Mapping):
            raise CommitRecordError("chain hop has no delegatee_signing_key")
        keys.append(key)
    return tuple(keys)


def _check_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, Mapping) or set(payload) != _FIELDS:
        raise CommitRecordError("commit payload has missing or unknown fields")
    body = dict(payload)
    if body["version"] != COMMIT_RECORD_VERSION:
        raise CommitRecordError("unsupported commit record version")
    for field in ("id", "effect_id", "action", "resource", "committer", "committer_key_id"):
        _string(body[field], field)
    digests = body["chain_digests"]
    if not isinstance(digests, list) or not 1 <= len(digests) <= MAX_CHAIN_DIGESTS:
        raise CommitRecordError(f"chain_digests must be an array of 1 to {MAX_CHAIN_DIGESTS} digests")
    for item in digests:
        _hex64(item, "chain_digests item")
    if len(set(digests)) != len(digests):
        raise CommitRecordError("chain_digests contains duplicate values")
    _hex64(body["invocation_digest"], "invocation_digest")
    if body["outcome"] not in _OUTCOMES:
        raise CommitRecordError("outcome must be committed")
    _integer(body["committed_at_ms"], "committed_at_ms")
    if body["time_precision_ms"] is not None:
        _integer(body["time_precision_ms"], "time_precision_ms", maximum=MAX_PRECISION_MS)
    if body["log_id"] is not None:
        _string(body["log_id"], "log_id")
    return body


def verify_commit_record(
    envelope: Mapping[str, Any],
    *,
    trusted_committer_keys: Mapping[str, Mapping[str, Any]],
    expected_committer: str,
    expected_chain_digests: Sequence[str],
    expected_invocation_digest: str,
    agent_keys: Iterable[Mapping[str, Any]],
    expected_action: str | None = None,
    expected_resource: str | None = None,
) -> VerifiedCommit:
    """Verify an ``adae-commit/1`` envelope and its binding. Raises on any failure.

    ``trusted_committer_keys`` maps key id to the committing party's public JWK.
    It is configured out of band. ``agent_keys`` are the delegatee keys of the
    chain (see ``delegatee_keys``). A commit record signed by one of them is the
    agent's own statement and is refused.
    """
    if not isinstance(trusted_committer_keys, Mapping) or not trusted_committer_keys:
        raise ValueError("trusted_committer_keys must be a non-empty mapping")
    _string(expected_committer, "expected_committer")
    _hex64(expected_invocation_digest, "expected_invocation_digest")
    expected_digests = list(expected_chain_digests)
    for item in expected_digests:
        _hex64(item, "expected_chain_digests item")
    agents = list(agent_keys)
    if not agents:
        raise ValueError("agent_keys must name the delegatee keys of the chain")

    if not isinstance(envelope, Mapping) or set(envelope) != {"payload", "signature"}:
        raise CommitRecordError("commit envelope must contain exactly payload and signature")
    body = _check_payload(envelope["payload"])

    jwk = trusted_committer_keys.get(body["committer_key_id"])
    if jwk is None:
        raise CommitRecordError("committer key is not trusted")
    if not isinstance(jwk, Mapping) or jwk.get("kid") != body["committer_key_id"]:
        raise CommitRecordError("trusted committer key identifier does not match its JWK")
    public = _public_key(jwk)
    for agent in agents:
        if not isinstance(agent, Mapping):
            raise TypeError("agent_keys must be JWK mappings")
        if agent.get("x") == jwk.get("x") or agent.get("kid") == jwk.get("kid"):
            raise CommitRecordError("commit record is signed by an agent key, not by the committing party")
    signature = _decode_signature(envelope["signature"])
    try:
        public.verify(signature, canonicalize_json(body))
    except Exception as exc:
        raise CommitRecordError("commit record signature verification failed") from exc

    if body["committer"] != expected_committer:
        raise CommitRecordError("commit record names a different committing party")
    if body["chain_digests"] != expected_digests:
        raise CommitRecordError("commit record does not bind the exact delegation chain")
    if body["invocation_digest"] != expected_invocation_digest:
        raise CommitRecordError("commit record does not bind this invocation")
    if expected_action is not None and body["action"] != expected_action:
        raise CommitRecordError("commit record names a different action")
    if expected_resource is not None and body["resource"] != expected_resource:
        raise CommitRecordError("commit record names a different resource")
    return VerifiedCommit(body, commit_record_digest(envelope), leaf_hash(dict(envelope)))


def _check_inclusion(
    record: Mapping[str, Any], inclusion: LogInclusion, heads: Mapping[str, LogHead], what: str,
) -> int:
    if not isinstance(inclusion, LogInclusion):
        raise CommitRecordError(f"{what} inclusion must be a LogInclusion")
    head = heads.get(inclusion.log_id)
    if not isinstance(head, LogHead) or head.log_id != inclusion.log_id:
        raise CommitRecordError(f"{what} inclusion names a log with no verified head")
    if inclusion.tree_size != head.tree_size:
        raise CommitRecordError(f"{what} inclusion is not proven against the verified head size")
    if not verify_inclusion_proof(
        dict(record), leaf_index=inclusion.leaf_index, tree_size=inclusion.tree_size,
        proof=list(inclusion.proof), expected_root_hash=head.root_hash,
    ):
        raise CommitRecordError(f"{what} inclusion proof does not verify")
    return inclusion.leaf_index


def order_commit_against_revocation(
    commit: VerifiedCommit,
    commit_envelope: Mapping[str, Any],
    revocation: HopRevocation,
    *,
    commit_inclusion: LogInclusion | None = None,
    log_heads: Mapping[str, LogHead] | None = None,
) -> CommitOrdering:
    """Order a verified commit against the revocation of one hop of its chain.

    Raises ``CommitRecordError`` on bad evidence. Supplied evidence that does
    not verify is an error. It is never ignored in favor of a weaker basis.
    """
    if not isinstance(commit, VerifiedCommit):
        raise TypeError("commit must come from verify_commit_record")
    if commit_record_digest(commit_envelope) != commit.digest:
        raise CommitRecordError("commit envelope is not the verified commit record")
    if not isinstance(revocation, HopRevocation):
        raise TypeError("revocation must be a HopRevocation")
    _hex64(revocation.subject_digest, "revocation subject_digest")
    if revocation.subject_digest not in commit.payload["chain_digests"]:
        raise CommitRecordError("revocation does not name a hop of the committed chain")
    effective_at = _integer(revocation.effective_at, "revocation effective_at", maximum=_SAFE_INT // 1000)
    rev_precision = _integer(revocation.precision_ms, "revocation precision_ms", maximum=MAX_PRECISION_MS)
    heads = dict(log_heads or {})

    commit_index = None
    if commit_inclusion is not None:
        log_id = commit.payload["log_id"]
        if log_id is None or commit_inclusion.log_id != log_id:
            raise CommitRecordError("commit inclusion is for a log the signed record does not name")
        commit_index = _check_inclusion(commit_envelope, commit_inclusion, heads, "commit")
    revocation_index = None
    if revocation.inclusion is not None:
        if not isinstance(revocation.record, Mapping):
            raise CommitRecordError("revocation inclusion needs the revocation record as its leaf")
        revocation_index = _check_inclusion(revocation.record, revocation.inclusion, heads, "revocation")

    committed = commit.payload["committed_at_ms"]
    precision = commit.payload["time_precision_ms"]
    commit_window = None if precision is None else (committed - precision, committed + precision)
    rev_ms = effective_at * 1000
    revocation_window = (rev_ms - rev_precision, rev_ms + rev_precision)

    def result(order, basis, reason, need=None):
        return CommitOrdering(order, basis, reason, commit_window, revocation_window,
                              commit_index, revocation_index, need)

    shared_log = (
        commit_index is not None and revocation_index is not None
        and commit_inclusion.log_id == revocation.inclusion.log_id
    )
    if shared_log:
        if commit_index == revocation_index:
            raise CommitRecordError("commit and revocation claim the same log position")
        if commit_index < revocation_index:
            return result(CommitOrder.BEFORE, f"log:{commit_inclusion.log_id}",
                          "the commit record is included in the verified log before the revocation")
        # A commit record logged after the revocation places nothing. Fall through to time.

    if commit_window is not None:
        if commit_window[1] < revocation_window[0]:
            return result(CommitOrder.BEFORE, "time", "commit window ends before the revocation window starts")
        if commit_window[0] > revocation_window[1]:
            return result(CommitOrder.AFTER, "time", "commit window starts after the revocation window ends")
    if commit_window is None:
        reason = "the commit record states no precision"
    else:
        reason = "the precision windows overlap"
    if shared_log:
        reason += " and the commit record is logged after the revocation"
    else:
        reason += " and no shared log orders the commit first"
    return result(CommitOrder.UNRESOLVED, None, reason, "ordering")


def commit_preceded_revocations(orderings: Iterable[CommitOrdering]) -> bool:
    """True only when every ordering places the commit before its revocation.

    ``unresolved`` and ``commit_after_revocation`` are not authorized.
    An empty list is an error. A caller with no revocation in scope must
    decide that case itself and not pass an empty list here.
    """
    items = list(orderings)
    if not items:
        raise CommitRecordError("no orderings given")
    return all(item.order is CommitOrder.BEFORE for item in items)


__all__ = [
    "COMMIT_RECORD_VERSION",
    "CommitOrder",
    "CommitOrdering",
    "CommitRecordError",
    "HopRevocation",
    "LogHead",
    "LogInclusion",
    "VerifiedCommit",
    "commit_preceded_revocations",
    "commit_record_digest",
    "delegatee_keys",
    "order_commit_against_revocation",
    "sign_commit_record",
    "verify_commit_record",
]
