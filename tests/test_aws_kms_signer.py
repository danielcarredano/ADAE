from __future__ import annotations

import pytest

cryptography = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.aws_kms import KmsEd25519Signer, KmsKeyConfigurationError


class FakeKms:
    def __init__(self, key_spec="ECC_NIST_EDWARDS25519", key_usage="SIGN_VERIFY", key_state="Enabled"):
        self.private_key = Ed25519PrivateKey.generate()
        self.public_der = self.private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.key_spec = key_spec
        self.key_usage = key_usage
        self.key_state = key_state
        self.sign_calls = []

    def describe_key(self, KeyId):
        return {"KeyMetadata": {
            "Arn": "arn:aws:kms:us-west-2:123456789012:key/test-key-id",
            "KeySpec": self.key_spec,
            "KeyUsage": self.key_usage,
            "KeyState": self.key_state,
        }}

    def get_public_key(self, KeyId):
        return {
            "KeyId": KeyId,
            "KeySpec": self.key_spec,
            "KeyUsage": self.key_usage,
            "SigningAlgorithms": ["ED25519_SHA_512"],
            "PublicKey": self.public_der,
        }

    def sign(self, **kwargs):
        self.sign_calls.append(kwargs)
        return {"Signature": self.private_key.sign(kwargs["Message"])}


def test_kms_ed25519_provider_signs_raw_jws_input_and_exports_public_jwk():
    client = FakeKms()
    signer = KmsEd25519Signer("arn:aws:kms:us-west-2:123456789012:key/test-key-id", kms_client=client)
    message = b"eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhZ2VudC0xIn0"
    signature = signer.sign(message)

    assert signer.algorithm == "EdDSA"
    assert signer.verify(message, signature)
    assert not signer.verify(message + b"x", signature)
    assert client.sign_calls[0]["MessageType"] == "RAW"
    assert client.sign_calls[0]["SigningAlgorithm"] == "ED25519_SHA_512"
    assert signer.public_jwk()["crv"] == "Ed25519"
    assert signer.public_jwk()["kid"] == signer.key_id


def test_rejects_non_ed25519_or_disabled_kms_keys():
    with pytest.raises(KmsKeyConfigurationError, match="ECC_NIST_EDWARDS25519"):
        KmsEd25519Signer("key", kms_client=FakeKms(key_spec="ECC_NIST_P256"))
    with pytest.raises(KmsKeyConfigurationError, match="enabled"):
        KmsEd25519Signer("key", kms_client=FakeKms(key_state="Disabled"))


def test_rejects_messages_over_kms_raw_sign_limit():
    signer = KmsEd25519Signer("key", kms_client=FakeKms())
    with pytest.raises(ValueError, match="4096 bytes"):
        signer.sign(b"x" * 4097)
    assert signer._client.sign_calls == []



def test_kms_public_jwk_is_strict_and_kid_does_not_leak_the_account():
    from ada_ledger.delegation import _public_key

    signer = KmsEd25519Signer("arn:aws:kms:us-west-2:123456789012:key/test-key-id", kms_client=FakeKms())
    jwk = signer.public_jwk()
    assert set(jwk) == {"kty", "crv", "kid", "x"}
    assert "123456789012" not in jwk["kid"]
    _public_key(jwk)  # accepted by the strict delegation verifier (L10)
    assert signer.public_jwk(include_alg=True)["alg"] == "EdDSA"
    signer.sign(b"payload")
    assert signer._client.sign_calls[-1]["KeyId"].startswith("arn:aws:kms:")
