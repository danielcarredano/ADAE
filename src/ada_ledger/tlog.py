"""C2SP-compatible transparency log primitives.

* ``tlog-checkpoint`` bodies: ``<origin>\\n<size>\\n<base64 root>\\n``.
* ``signed-note`` signatures: ``— <name> base64(keyhash[4] || sig)`` with
  Ed25519 keys (algorithm byte ``0x01``), verifier keys ``name+hash+base64``.
* ``tlog-cosignature`` (cosignature/v1, algorithm byte ``0x04``): the witness
  signs ``"cosignature/v1\\ntime <t>\\n" + checkpoint body`` and the signature
  line carries ``keyhash[4] || timestamp(8, big-endian) || sig[64]``.
* RFC 6962 inclusion / consistency proofs computed from leaf hashes.

Verification never trusts the log operator: a checkpoint is accepted only with
the log's own signature **and** a quorum of cosignatures from distinct,
configured witness keys that are not the log key.
"""
from __future__ import annotations

import base64
import hashlib
import struct
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .signing import public_key_bytes
from .transparency import _hash, _largest_power_of_two_less_than, _node_hash, _tree_hash

ALG_ED25519 = 0x01
ALG_COSIGNATURE_V1 = 0x04
_DASH = "\u2014 "


class TlogError(ValueError):
    """A checkpoint, note, cosignature or proof failed verification."""


def _key_hash(name: str, alg: int, public: bytes) -> bytes:
    return hashlib.sha256(name.encode() + b"\n" + bytes([alg]) + public).digest()[:4]


def _check_name(name: str) -> None:
    if not name or any(ch.isspace() or ch == "+" for ch in name):
        raise TlogError("note key names must be non-empty without spaces or '+'")


@dataclass(frozen=True, slots=True)
class NoteVerifier:
    name: str
    alg: int
    public_key: bytes

    @property
    def key_hash(self) -> bytes:
        return _key_hash(self.name, self.alg, self.public_key)

    def vkey(self) -> str:
        return f"{self.name}+{self.key_hash.hex()}+{base64.b64encode(bytes([self.alg]) + self.public_key).decode()}"

    @classmethod
    def parse(cls, vkey: str) -> NoteVerifier:
        try:
            name, hash_hex, key_b64 = vkey.strip().split("+", 2)
            raw = base64.b64decode(key_b64, validate=True)
        except ValueError as exc:
            raise TlogError("verifier key must be name+hash+base64") from exc
        _check_name(name)
        if len(raw) != 33 or raw[0] not in (ALG_ED25519, ALG_COSIGNATURE_V1):
            raise TlogError("only Ed25519 note and cosignature/v1 keys are supported")
        verifier = cls(name, raw[0], raw[1:])
        if verifier.key_hash.hex() != hash_hex:
            raise TlogError("verifier key hash does not match its key")
        return verifier


def verifier_for(signer, name: str, *, cosignature: bool = False) -> NoteVerifier:
    _check_name(name)
    return NoteVerifier(name, ALG_COSIGNATURE_V1 if cosignature else ALG_ED25519, public_key_bytes(signer))


def checkpoint_body(origin: str, tree_size: int, root_hash_hex: str, extensions: Sequence[str] = ()) -> str:
    if not origin or "\n" in origin:
        raise TlogError("origin must be a single non-empty line")
    if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size < 0:
        raise TlogError("tree size must be a non-negative integer")
    root = bytes.fromhex(root_hash_hex)
    if len(root) != 32:
        raise TlogError("root hash must be SHA-256")
    lines = [origin, str(tree_size), base64.b64encode(root).decode(), *extensions]
    return "\n".join(lines) + "\n"


@dataclass(frozen=True, slots=True)
class Checkpoint:
    origin: str
    tree_size: int
    root_hash: str
    body: str
    signatures: tuple[tuple[str, bytes], ...]  # (name, raw signature blob)


def parse_note(note: str) -> Checkpoint:
    if not isinstance(note, str) or len(note) > 1 << 20 or "\n\n" not in note or not note.endswith("\n"):
        raise TlogError("signed note must be text, a blank line, then signature lines")
    body, _, sig_block = note.partition("\n\n")
    body += "\n"
    lines = body.split("\n")[:-1]
    if len(lines) < 3:
        raise TlogError("checkpoint body needs origin, size and root hash")
    origin, size_text, root_b64 = lines[0], lines[1], lines[2]
    if not size_text.isdigit() or (size_text != "0" and size_text.startswith("0")):
        raise TlogError("checkpoint size must be a canonical decimal")
    try:
        root = base64.b64decode(root_b64, validate=True)
    except ValueError as exc:
        raise TlogError("checkpoint root is not base64") from exc
    if len(root) != 32 or base64.b64encode(root).decode() != root_b64:
        raise TlogError("checkpoint root must be canonical base64 SHA-256")
    signatures = []
    for line in sig_block.split("\n")[:-1]:
        if not line.startswith(_DASH):
            raise TlogError("signature lines must start with an em dash")
        try:
            name, blob_b64 = line[len(_DASH):].split(" ")
            blob = base64.b64decode(blob_b64, validate=True)
        except ValueError as exc:
            raise TlogError("malformed signature line") from exc
        if len(blob) < 5:
            raise TlogError("signature blob too short")
        signatures.append((name, blob))
    if not signatures:
        raise TlogError("signed note carries no signatures")
    return Checkpoint(origin, int(size_text), root.hex(), body, tuple(signatures))


def sign_checkpoint(body: str, signer, name: str) -> str:
    """Return a signed note with the log operator's Ed25519 signature."""
    verifier = verifier_for(signer, name)
    signature = signer.sign(body.encode())
    return f"{body}\n{_DASH}{name} {base64.b64encode(verifier.key_hash + signature).decode()}\n"


def cosignature_line(body: str, signer, name: str, *, timestamp: int | None = None) -> str:
    """tlog-cosignature/v1 line for ``body`` produced by a witness key."""
    verifier = verifier_for(signer, name, cosignature=True)
    ts = int(time.time()) if timestamp is None else timestamp
    message = f"cosignature/v1\ntime {ts}\n{body}".encode()
    signature = signer.sign(message)
    blob = verifier.key_hash + struct.pack(">Q", ts) + signature
    return f"{_DASH}{name} {base64.b64encode(blob).decode()}\n"


def add_signature_lines(note: str, lines: Iterable[str]) -> str:
    existing = set(note.split("\n"))
    extra = "".join(line for line in lines if line.rstrip("\n") not in existing)
    return note + extra


def _verify(public: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


@dataclass(frozen=True, slots=True)
class VerifiedCheckpoint:
    origin: str
    tree_size: int
    root_hash: str
    body: str
    witnesses: tuple[str, ...]
    cosigned_at: Mapping[str, int]


def verify_checkpoint(
    note: str,
    *,
    log_verifier: NoteVerifier,
    witness_verifiers: Sequence[NoteVerifier],
    quorum: int,
    expected_origin: str | None = None,
    now: int | None = None,
    max_cosignature_age_seconds: int | None = None,
) -> VerifiedCheckpoint:
    """Verify the log signature and an independent witness quorum."""
    checkpoint = parse_note(note)
    if expected_origin is not None and checkpoint.origin != expected_origin:
        raise TlogError("checkpoint origin mismatch")
    if quorum < 1:
        raise TlogError("witness quorum must be at least 1")
    if log_verifier.alg != ALG_ED25519:
        raise TlogError("log key must be an Ed25519 note key")
    witnesses_by_hash: dict[tuple[str, bytes], NoteVerifier] = {}
    for item in witness_verifiers:
        if item.alg != ALG_COSIGNATURE_V1:
            raise TlogError(f"witness {item.name} must use a cosignature/v1 key")
        if item.public_key == log_verifier.public_key:
            raise TlogError("the log operator key cannot also serve as a witness")
        witnesses_by_hash[(item.name, item.key_hash)] = item
    if len({item.public_key for item in witnesses_by_hash.values()}) < quorum:
        raise TlogError("configured witnesses are fewer than the quorum")
    log_ok = False
    seen_keys: set[bytes] = set()
    names: list[str] = []
    cosigned: dict[str, int] = {}
    current = int(time.time()) if now is None else now
    for name, blob in checkpoint.signatures:
        key_hash, rest = blob[:4], blob[4:]
        if name == log_verifier.name and key_hash == log_verifier.key_hash:
            if _verify(log_verifier.public_key, rest, checkpoint.body.encode()):
                log_ok = True
            continue
        witness = witnesses_by_hash.get((name, key_hash))
        if witness is None or len(rest) != 72:
            continue  # unknown signers are ignored, as in signed-note
        timestamp = struct.unpack(">Q", rest[:8])[0]
        message = f"cosignature/v1\ntime {timestamp}\n{checkpoint.body}".encode()
        if not _verify(witness.public_key, rest[8:], message):
            raise TlogError(f"invalid cosignature from {name}")
        if timestamp > current + 300:
            raise TlogError(f"cosignature from {name} is from the future")
        if max_cosignature_age_seconds is not None and current - timestamp > max_cosignature_age_seconds:
            continue
        if witness.public_key in seen_keys:
            continue
        seen_keys.add(witness.public_key)
        names.append(name)
        cosigned[name] = timestamp
    if not log_ok:
        raise TlogError("checkpoint is not signed by the log key")
    if len(seen_keys) < quorum:
        raise TlogError(f"checkpoint has {len(seen_keys)} independent witness cosignatures; quorum is {quorum}")
    return VerifiedCheckpoint(checkpoint.origin, checkpoint.tree_size, checkpoint.root_hash, checkpoint.body,
                              tuple(sorted(names)), cosigned)


# --------------------------------------------------------------------------- RFC 6962 proofs over leaf hashes


def root_from_leaf_hashes(leaf_hashes: Sequence[str]) -> str:
    return _tree_hash([bytes.fromhex(item) for item in leaf_hashes]).hex()


def inclusion_proof(leaf_hashes: Sequence[str], index: int) -> list[str]:
    hashes = [bytes.fromhex(item) for item in leaf_hashes]
    if not 0 <= index < len(hashes):
        raise TlogError("leaf index outside the tree")

    def audit(i: int, subset: Sequence[bytes]) -> list[bytes]:
        if len(subset) == 1:
            return []
        split = _largest_power_of_two_less_than(len(subset))
        if i < split:
            return audit(i, subset[:split]) + [_tree_hash(subset[split:])]
        return audit(i - split, subset[split:]) + [_tree_hash(subset[:split])]

    return [item.hex() for item in audit(index, hashes)]


def consistency_proof(leaf_hashes: Sequence[str], old_size: int) -> list[str]:
    hashes = [bytes.fromhex(item) for item in leaf_hashes]
    if not 0 <= old_size <= len(hashes):
        raise TlogError("old size outside the tree")

    def subproof(m: int, subset: Sequence[bytes], complete: bool) -> list[bytes]:
        n = len(subset)
        if m == n:
            return [] if complete else [_tree_hash(subset)]
        split = _largest_power_of_two_less_than(n)
        if m <= split:
            return subproof(m, subset[:split], complete) + [_tree_hash(subset[split:])]
        return subproof(m - split, subset[split:], False) + [_tree_hash(subset[:split])]

    if old_size in (0, len(hashes)):
        return []
    return [item.hex() for item in subproof(old_size, hashes, True)]


def verify_inclusion(leaf_hash_hex: str, *, index: int, tree_size: int, proof: Sequence[str], root_hash: str) -> bool:
    try:
        if not 0 <= index < tree_size:
            return False
        fn, sn = index, tree_size - 1
        node = _hash(leaf_hash_hex)
        for encoded in proof:
            sibling = _hash(encoded)
            if fn & 1 or fn == sn:
                node = _node_hash(sibling, node)
                while fn & 1 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                node = _node_hash(node, sibling)
            fn >>= 1
            sn >>= 1
        return sn == 0 and node.hex() == root_hash
    except (ValueError, TypeError):
        return False


def leaf_hash_of_text(leaf_text: str) -> str:
    """RFC 6962 leaf hash over the exact stored leaf bytes."""
    return hashlib.sha256(b"\x00" + leaf_text.encode("utf-8")).hexdigest()


__all__ = [
    "Checkpoint",
    "NoteVerifier",
    "TlogError",
    "VerifiedCheckpoint",
    "add_signature_lines",
    "checkpoint_body",
    "consistency_proof",
    "cosignature_line",
    "inclusion_proof",
    "leaf_hash_of_text",
    "parse_note",
    "root_from_leaf_hashes",
    "sign_checkpoint",
    "verifier_for",
    "verify_checkpoint",
    "verify_inclusion",
]
