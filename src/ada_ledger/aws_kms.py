from __future__ import annotations

import base64
import hashlib
from typing import Any


class KmsKeyConfigurationError(ValueError):
    """The configured KMS key cannot produce compatible Ed25519 signatures."""


class KmsEd25519Signer:
    """Ed25519 signing provider backed by an AWS KMS asymmetric key.

    The private key remains inside AWS KMS. This provider signs the exact JWS
    signing-input bytes using ED25519_SHA_512 with MessageType=RAW, which is
    compatible with ordinary Ed25519 verification.
    """

    algorithm = "EdDSA"
    kms_signing_algorithm = "ED25519_SHA_512"
    max_message_bytes = 4096

    def __init__(self, key_id: str, *, kms_client: Any | None = None) -> None:
        if not key_id or not key_id.strip():
            raise ValueError("an immutable AWS KMS key ID or ARN is required")
        if kms_client is None:
            try:
                import boto3
            except ImportError as exc:  # pragma: no cover
                raise RuntimeError("Install the AWS KMS extra: pip install '.[aws-kms]'") from exc
            kms_client = boto3.client("kms")
        self._client = kms_client
        description = kms_client.describe_key(KeyId=key_id)["KeyMetadata"]
        if description.get("KeyState") != "Enabled":
            raise KmsKeyConfigurationError("AWS KMS signing key must be enabled")
        if description.get("KeySpec") != "ECC_NIST_EDWARDS25519":
            raise KmsKeyConfigurationError("AWS KMS key must use ECC_NIST_EDWARDS25519")
        if description.get("KeyUsage") != "SIGN_VERIFY":
            raise KmsKeyConfigurationError("AWS KMS key usage must be SIGN_VERIFY")

        public = kms_client.get_public_key(KeyId=key_id)
        if public.get("KeySpec") != "ECC_NIST_EDWARDS25519":
            raise KmsKeyConfigurationError("AWS KMS public key is not Ed25519")
        if public.get("KeyUsage") != "SIGN_VERIFY":
            raise KmsKeyConfigurationError("AWS KMS public key is not configured for signing")
        if self.kms_signing_algorithm not in public.get("SigningAlgorithms", []):
            raise KmsKeyConfigurationError("AWS KMS key does not support ED25519_SHA_512")

        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey,
            )
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("Install the AWS KMS extra: pip install '.[aws-kms]'") from exc

        loaded = serialization.load_der_public_key(public["PublicKey"])
        if not isinstance(loaded, Ed25519PublicKey):
            raise KmsKeyConfigurationError("AWS KMS returned a non-Ed25519 public key")
        self._public_key = loaded
        self._public_key_raw = loaded.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.key_id = description.get("Arn") or public.get("KeyId") or key_id
        self.kid = self.key_id
        self.public_key_fingerprint = hashlib.sha256(self._public_key_raw).hexdigest()

    def sign(self, message: bytes) -> bytes:
        """Sign JWS signing-input bytes without exporting private key material."""
        if not isinstance(message, bytes):
            raise TypeError("message must be bytes")
        if not message:
            raise ValueError("message must not be empty")
        if len(message) > self.max_message_bytes:
            raise ValueError("AWS KMS Sign accepts messages up to 4096 bytes; use a compatible profile")
        response = self._client.sign(
            KeyId=self.key_id,
            Message=message,
            MessageType="RAW",
            SigningAlgorithm=self.kms_signing_algorithm,
        )
        signature = response.get("Signature")
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise RuntimeError("AWS KMS returned an invalid Ed25519 signature")
        return signature

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verify locally using the public key returned by KMS."""
        from cryptography.exceptions import InvalidSignature

        try:
            self._public_key.verify(signature, message)
            return True
        except InvalidSignature:
            return False

    def public_jwk(self) -> dict[str, str]:
        """Return public OKP JWK fields suitable for an EdDSA trust anchor."""
        x = base64.urlsafe_b64encode(self._public_key_raw).rstrip(b"=").decode("ascii")
        return {"kty": "OKP", "crv": "Ed25519", "x": x, "kid": self.kid, "alg": self.algorithm}

