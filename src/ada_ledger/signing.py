"""Ed25519 signer interface shared by receipts, evidence, checkpoints and witnesses.

A signer exposes ``algorithm == "EdDSA"``, a stable ``kid``, ``sign(bytes) ->
64 bytes``, ``verify(bytes, bytes) -> bool`` and ``public_jwk()`` returning the
exact ``{kty, crv, kid, x}`` public JWK. :class:`LocalEd25519Signer` and
:class:`ada_ledger.aws_kms.KmsEd25519Signer` both satisfy it, so receipts and
checkpoints can be signed by AWS KMS without exporting private keys.
"""
from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class Ed25519Signer(Protocol):
    algorithm: str
    kid: str

    def sign(self, message: bytes) -> bytes: ...

    def verify(self, message: bytes, signature: bytes) -> bool: ...

    def public_jwk(self) -> dict[str, str]: ...


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def public_key_bytes(signer: Any) -> bytes:
    """Raw 32-byte Ed25519 public key of any compliant signer."""
    jwk = signer.public_jwk()
    raw = base64.urlsafe_b64decode(jwk["x"] + "=" * (-len(jwk["x"]) % 4))
    if len(raw) != 32:
        raise ValueError("signer public key is not Ed25519")
    return raw


class LocalEd25519Signer:
    """In-process Ed25519 signer (tests, witnesses, development)."""

    algorithm = "EdDSA"

    def __init__(self, kid: str, private_key: Ed25519PrivateKey | None = None) -> None:
        if not isinstance(kid, str) or not kid:
            raise ValueError("kid is required")
        self.kid = self.key_id = kid
        self._private = private_key or Ed25519PrivateKey.generate()
        self._public: Ed25519PublicKey = self._private.public_key()

    @classmethod
    def generate(cls, kid: str) -> LocalEd25519Signer:
        return cls(kid)

    @classmethod
    def from_seed_file(cls, path: str | Path, kid: str) -> LocalEd25519Signer:
        raw = Path(path).read_bytes().strip()
        seed = base64.urlsafe_b64decode(raw + b"=" * (-len(raw) % 4))
        if len(seed) != 32:
            raise ValueError("Ed25519 seed file must hold 32 base64url bytes")
        return cls(kid, Ed25519PrivateKey.from_private_bytes(seed))

    def seed_b64(self) -> str:
        return _b64(self._private.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))

    def sign(self, message: bytes) -> bytes:
        if not isinstance(message, bytes) or not message:
            raise ValueError("message must be non-empty bytes")
        return self._private.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            self._public.verify(signature, message)
            return True
        except InvalidSignature:
            return False

    def public_jwk(self) -> dict[str, str]:
        raw = self._public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {"kty": "OKP", "crv": "Ed25519", "kid": self.kid, "x": _b64(raw)}


__all__ = ["Ed25519Signer", "LocalEd25519Signer", "public_key_bytes"]
