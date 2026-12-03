"""Deterministic Ed25519 keys and helpers for reproducible vectors."""
from __future__ import annotations

import base64
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.signing import LocalEd25519Signer

FIXED_NOW = 1_800_000_000  # 2027-01-15T08:00:00Z, the clock every vector is evaluated at


def fixed_signer(label: str, kid: str | None = None) -> LocalEd25519Signer:
    seed = hashlib.sha256(b"adae-conformance-key:" + label.encode()).digest()
    return LocalEd25519Signer(kid or label, Ed25519PrivateKey.from_private_bytes(seed))


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
