from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .canonical_json import canonicalize_json, sha256_json
from .trust import TrustAnchorProofError, ed25519_public_key_from_jwk, jwk_thumbprint


class TransparencyError(ValueError):
    """Invalid Merkle evidence, checkpoint, or witness quorum."""


@dataclass(frozen=True)
class VerifiedWitnessCheckpoint:
    log_id: str
    tree_size: int
    root_hash: str
    timestamp: int
    previous_checkpoint_digest: str | None
    checkpoint_digest: str
    witnesses: tuple[str, ...]


_HEX = re.compile(r"^[a-f0-9]{64}$")
_B64URL = re.compile(r"^[A-Za-z0-9_-]{86}$")
_CHECKPOINT_FIELDS = {
    "profile", "log_id", "tree_size", "root_hash", "timestamp",
    "previous_checkpoint_digest",
}


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(value: Any) -> bytes:
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise TransparencyError("signature must be canonical 64-byte base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "==")
    except Exception as exc:
        raise TransparencyError("signature is invalid base64url") from exc
    if len(raw) != 64 or _b64encode(raw) != value:
        raise TransparencyError("signature must be canonical 64-byte base64url")
    return raw


def _hash(value: str) -> bytes:
    if not isinstance(value, str) or not _HEX.fullmatch(value):
        raise TransparencyError("Merkle hash must be lowercase SHA-256 hex")
    return bytes.fromhex(value)


def leaf_hash(record: Any) -> str:
    """RFC 6962-style leaf hash: SHA-256(0x00 || JCS(record))."""
    return hashlib.sha256(b"\x00" + canonicalize_json(record)).hexdigest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(value: int) -> int:
    if value < 2:
        raise ValueError("tree split requires at least two leaves")
    return 1 << ((value - 1).bit_length() - 1)


def _tree_hash(hashes: Sequence[bytes]) -> bytes:
    size = len(hashes)
    if size == 0:
        return hashlib.sha256(b"").digest()
    if size == 1:
        return hashes[0]
    split = _largest_power_of_two_less_than(size)
    return _node_hash(_tree_hash(hashes[:split]), _tree_hash(hashes[split:]))


def merkle_root(records: Sequence[Any]) -> str:
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise TransparencyError("records must be a sequence")
    return _tree_hash([bytes.fromhex(leaf_hash(item)) for item in records]).hex()


def build_inclusion_proof(records: Sequence[Any], leaf_index: int) -> list[str]:
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise TransparencyError("records must be a sequence")
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int) or not 0 <= leaf_index < len(records):
        raise TransparencyError("leaf_index is outside the tree")
    hashes = [bytes.fromhex(leaf_hash(item)) for item in records]

    def audit(index: int, subset: Sequence[bytes]) -> list[bytes]:
        if len(subset) == 1:
            return []
        split = _largest_power_of_two_less_than(len(subset))
        if index < split:
            return audit(index, subset[:split]) + [_tree_hash(subset[split:])]
        return audit(index - split, subset[split:]) + [_tree_hash(subset[:split])]

    return [item.hex() for item in audit(leaf_index, hashes)]


def verify_inclusion_proof(
    record: Any,
    *,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[str],
    expected_root_hash: str,
) -> bool:
    try:
        if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size < 1:
            return False
        if isinstance(leaf_index, bool) or not isinstance(leaf_index, int) or not 0 <= leaf_index < tree_size:
            return False
        if not isinstance(proof, Sequence) or isinstance(proof, (str, bytes)):
            return False
        fn = leaf_index
        sn = tree_size - 1
        root = bytes.fromhex(leaf_hash(record))
        for encoded in proof:
            sibling = _hash(encoded)
            if fn & 1 or fn == sn:
                root = _node_hash(sibling, root)
                while fn & 1 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                root = _node_hash(root, sibling)
            fn >>= 1
            sn >>= 1
        return sn == 0 and root.hex() == expected_root_hash and bool(_HEX.fullmatch(expected_root_hash))
    except (TransparencyError, TypeError, ValueError):
        return False


def build_consistency_proof(records: Sequence[Any], old_size: int) -> list[str]:
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise TransparencyError("records must be a sequence")
    if isinstance(old_size, bool) or not isinstance(old_size, int) or not 0 <= old_size <= len(records):
        raise TransparencyError("old_size is outside the tree")
    hashes = [bytes.fromhex(leaf_hash(item)) for item in records]

    def subproof(m: int, subset: Sequence[bytes], complete: bool) -> list[bytes]:
        n = len(subset)
        if m == n:
            return [] if complete else [_tree_hash(subset)]
        split = _largest_power_of_two_less_than(n)
        if m <= split:
            return subproof(m, subset[:split], complete) + [_tree_hash(subset[split:])]
        return subproof(m - split, subset[split:], False) + [_tree_hash(subset[:split])]

    if old_size == 0 or old_size == len(hashes):
        return []
    return [item.hex() for item in subproof(old_size, hashes, True)]


def verify_consistency_proof(
    *,
    old_size: int,
    new_size: int,
    old_root_hash: str,
    new_root_hash: str,
    proof: Sequence[str],
) -> bool:
    try:
        if any(isinstance(x, bool) or not isinstance(x, int) for x in (old_size, new_size)):
            return False
        if old_size < 0 or new_size < old_size:
            return False
        old_root = _hash(old_root_hash)
        new_root = _hash(new_root_hash)
        empty_root = hashlib.sha256(b"").digest()
        if old_size == 0:
            return len(proof) == 0 and old_root == empty_root and (new_size != 0 or new_root == empty_root)
        if old_size == new_size:
            return len(proof) == 0 and old_root == new_root and (new_size != 0 or new_root == empty_root)
        if not isinstance(proof, Sequence) or isinstance(proof, (str, bytes)):
            return False
        path = [_hash(item) for item in proof]
        fn = old_size - 1
        sn = new_size - 1
        while fn & 1:
            fn >>= 1
            sn >>= 1
        if fn == 0:
            first_root = old_root
            second_root = old_root
        else:
            if not path:
                return False
            first_root = path.pop(0)
            second_root = first_root
        for sibling in path:
            if sn == 0:
                return False
            if fn & 1 or fn == sn:
                first_root = _node_hash(sibling, first_root)
                second_root = _node_hash(sibling, second_root)
                while fn & 1 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                second_root = _node_hash(second_root, sibling)
            fn >>= 1
            sn >>= 1
        return sn == 0 and first_root == old_root and second_root == new_root
    except (TransparencyError, TypeError, ValueError):
        return False


def checkpoint_digest(checkpoint: Mapping[str, Any]) -> str:
    if not isinstance(checkpoint, Mapping) or set(checkpoint) != {"payload", "signatures"}:
        raise TransparencyError("checkpoint envelope must contain payload and signatures")
    return sha256_json(dict(checkpoint))


def create_witness_checkpoint(
    *,
    log_id: str,
    records: Sequence[Any],
    witness_signers: Mapping[str, Mapping[str, Any]],
    timestamp: int | None = None,
    previous_checkpoint_digest: str | None = None,
) -> dict[str, Any]:
    if not isinstance(log_id, str) or not log_id:
        raise TransparencyError("log_id must be a non-empty string")
    if not isinstance(witness_signers, Mapping) or not witness_signers:
        raise TransparencyError("at least one witness signer is required")
    ts = int(datetime.now(UTC).timestamp()) if timestamp is None else timestamp
    if isinstance(ts, bool) or not isinstance(ts, int) or ts < 0:
        raise TransparencyError("timestamp must be a non-negative integer")
    if previous_checkpoint_digest is not None and not _HEX.fullmatch(previous_checkpoint_digest):
        raise TransparencyError("previous checkpoint digest must be lowercase SHA-256 hex")
    payload = {
        "profile": "adae-merkle-checkpoint/1",
        "log_id": log_id,
        "tree_size": len(records),
        "root_hash": merkle_root(records),
        "timestamp": ts,
        "previous_checkpoint_digest": previous_checkpoint_digest,
    }
    message = canonicalize_json(payload)
    signatures = []
    for witness_id, signer in witness_signers.items():
        if not isinstance(witness_id, str) or not witness_id or not isinstance(signer, Mapping):
            raise TransparencyError("witness signer entries must map witness IDs to signer objects")
        kid = signer.get("kid")
        private_key = signer.get("private_key")
        if not isinstance(kid, str) or not kid or private_key is None:
            raise TransparencyError("witness signer requires kid and private_key")
        try:
            signature = private_key.sign(message)
        except Exception as exc:
            raise TransparencyError(f"witness {witness_id} could not sign checkpoint") from exc
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise TransparencyError(f"witness {witness_id} did not return an Ed25519 signature")
        signatures.append({"witness_id": witness_id, "kid": kid, "signature": _b64encode(signature)})
    signatures.sort(key=lambda item: item["witness_id"])
    return {"payload": payload, "signatures": signatures}


def verify_witness_checkpoint(
    checkpoint: Mapping[str, Any],
    *,
    trusted_witness_keys: Mapping[str, Mapping[str, Mapping[str, Any]]],
    min_quorum: int,
    expected_log_id: str,
    now: datetime | None = None,
    max_future_skew_seconds: int = 300,
) -> VerifiedWitnessCheckpoint:
    if not isinstance(checkpoint, Mapping) or set(checkpoint) != {"payload", "signatures"}:
        raise TransparencyError("checkpoint envelope must contain exactly payload and signatures")
    payload = checkpoint["payload"]
    signatures = checkpoint["signatures"]
    if not isinstance(payload, Mapping) or set(payload) != _CHECKPOINT_FIELDS:
        raise TransparencyError("checkpoint payload has missing or unknown fields")
    if payload["profile"] != "adae-merkle-checkpoint/1" or payload["log_id"] != expected_log_id:
        raise TransparencyError("checkpoint profile or log_id mismatch")
    tree_size, ts = payload["tree_size"], payload["timestamp"]
    if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in (tree_size, ts)):
        raise TransparencyError("tree_size and timestamp must be non-negative integers")
    _hash(payload["root_hash"])
    previous = payload["previous_checkpoint_digest"]
    if previous is not None:
        _hash(previous)
    if isinstance(min_quorum, bool) or not isinstance(min_quorum, int) or min_quorum < 1:
        raise ValueError("min_quorum must be a positive integer")
    if isinstance(max_future_skew_seconds, bool) or not isinstance(max_future_skew_seconds, int) or max_future_skew_seconds < 0:
        raise ValueError("max_future_skew_seconds must be a non-negative integer")
    if not isinstance(trusted_witness_keys, Mapping) or len(trusted_witness_keys) < min_quorum:
        raise TransparencyError("trusted witness registry is smaller than the required quorum")
    if not isinstance(signatures, Sequence) or isinstance(signatures, (str, bytes)):
        raise TransparencyError("checkpoint signatures must be an array")
    current = now or datetime.now(UTC)
    if not isinstance(current, datetime) or current.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    if ts > int(current.timestamp()) + max_future_skew_seconds:
        raise TransparencyError("checkpoint timestamp is too far in the future")

    message = canonicalize_json(dict(payload))
    witness_ids: set[str] = set()
    thumbprints: set[str] = set()
    for entry in signatures:
        if not isinstance(entry, Mapping) or set(entry) != {"witness_id", "kid", "signature"}:
            raise TransparencyError("witness signature entry has missing or unknown fields")
        witness_id, kid = entry["witness_id"], entry["kid"]
        if not isinstance(witness_id, str) or not witness_id or witness_id in witness_ids:
            raise TransparencyError("witness IDs must be non-empty and unique")
        if not isinstance(kid, str) or not kid:
            raise TransparencyError("witness key ID must be non-empty")
        keys = trusted_witness_keys.get(witness_id)
        jwk = keys.get(kid) if isinstance(keys, Mapping) else None
        if not isinstance(jwk, Mapping) or jwk.get("kid") != kid:
            raise TransparencyError(f"witness key {kid} is not trusted for {witness_id}")
        try:
            thumbprint = jwk_thumbprint(jwk)
            public_key = ed25519_public_key_from_jwk(jwk)
        except (TrustAnchorProofError, TypeError, ValueError) as exc:
            raise TransparencyError("trusted witness key is not a valid public Ed25519 JWK") from exc
        if thumbprint in thumbprints:
            raise TransparencyError("witness quorum reuses the same public key under multiple identities")
        signature = _b64decode(entry["signature"])
        try:
            public_key.verify(signature, message)
        except Exception as exc:
            raise TransparencyError(f"witness signature failed for {witness_id}") from exc
        witness_ids.add(witness_id)
        thumbprints.add(thumbprint)
    if len(witness_ids) < min_quorum:
        raise TransparencyError("checkpoint does not meet the independent witness quorum")
    return VerifiedWitnessCheckpoint(
        log_id=payload["log_id"],
        tree_size=tree_size,
        root_hash=payload["root_hash"],
        timestamp=ts,
        previous_checkpoint_digest=previous,
        checkpoint_digest=checkpoint_digest(checkpoint),
        witnesses=tuple(sorted(witness_ids)),
    )


def verify_checkpoint_transition(
    old_checkpoint: Mapping[str, Any],
    new_checkpoint: Mapping[str, Any],
    *,
    consistency_proof: Sequence[str],
    trusted_witness_keys: Mapping[str, Mapping[str, Mapping[str, Any]]],
    min_quorum: int,
    expected_log_id: str,
    now: datetime | None = None,
) -> tuple[VerifiedWitnessCheckpoint, VerifiedWitnessCheckpoint]:
    old = verify_witness_checkpoint(
        old_checkpoint, trusted_witness_keys=trusted_witness_keys,
        min_quorum=min_quorum, expected_log_id=expected_log_id, now=now,
    )
    new = verify_witness_checkpoint(
        new_checkpoint, trusted_witness_keys=trusted_witness_keys,
        min_quorum=min_quorum, expected_log_id=expected_log_id, now=now,
    )
    if new.tree_size < old.tree_size:
        raise TransparencyError("checkpoint tree size cannot move backwards")
    if new.timestamp < old.timestamp:
        raise TransparencyError("checkpoint timestamp cannot move backwards")
    if new.previous_checkpoint_digest != old.checkpoint_digest:
        raise TransparencyError("new checkpoint does not extend the exact previous checkpoint")
    if not verify_consistency_proof(
        old_size=old.tree_size, new_size=new.tree_size,
        old_root_hash=old.root_hash, new_root_hash=new.root_hash,
        proof=consistency_proof,
    ):
        raise TransparencyError("Merkle consistency proof failed")
    return old, new

