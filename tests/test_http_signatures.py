from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.http_signatures import (
    ADAE_HTTP_SIGNATURE_TAG,
    HttpSignatureError,
    sign_http_message,
    verify_http_message,
)


class LocalEd25519Signer:
    algorithm = "EdDSA"

    def __init__(self, key_id: str):
        self.key_id = key_id
        self.kid = key_id
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key()

    def sign(self, message: bytes) -> bytes:
        return self.private.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        try:
            self.public.verify(signature, message)
            return True
        except InvalidSignature:
            return False


def make_request(body: bytes):
    return requests.Request(
        "POST",
        "https://agent.example.org/v1/actions?tenant=tenant-1",
        data=body,
        headers={"Content-Type": "application/json"},
    ).prepare()


def sign_request():
    body = b'{"action":"transfer","amount_minor":"2500"}'
    request = make_request(body)
    signer = LocalEd25519Signer("spiffe://example.org/agent-a")
    now = datetime.now(UTC).replace(microsecond=0)
    nonce = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
    signed = sign_http_message(
        request,
        body=body,
        signer=signer,
        nonce=nonce,
        created=now,
        expires=now + timedelta(minutes=2),
    )
    return request, body, signer, signed


def test_rfc9421_remote_ed25519_sign_and_verify_round_trip():
    request, body, signer, signed = sign_request()
    verified = verify_http_message(
        request, body=body, public_keys={signer.key_id: signer.public}
    )
    assert verified.key_id == signer.key_id
    assert verified.nonce == signed.nonce
    assert verified.tag == ADAE_HTTP_SIGNATURE_TAG
    assert verified.body_sha256 == signed.body_sha256
    assert "@method" in verified.covered_components
    assert "content-digest" in verified.covered_components


def test_http_signature_rejects_tampered_body_and_method():
    request, body, signer, _ = sign_request()
    request.body = body + b" "
    with pytest.raises(HttpSignatureError, match="body digest"):
        verify_http_message(
            request, body=request.body, public_keys={signer.key_id: signer.public}
        )

    request, body, signer, _ = sign_request()
    request.method = "DELETE"
    with pytest.raises(HttpSignatureError, match="signature"):
        verify_http_message(
            request, body=body, public_keys={signer.key_id: signer.public}
        )


def test_http_signature_requires_trusted_keys_and_rejects_wrong_tag():
    request, body, signer, _ = sign_request()
    with pytest.raises(HttpSignatureError, match="trusted public key"):
        verify_http_message(request, body=body, public_keys={})

    with pytest.raises(HttpSignatureError, match="signature"):
        verify_http_message(
            request, body=body, public_keys={signer.key_id: signer.public},
            expected_tag="another-profile",
        )


def test_http_signature_rejects_tampered_content_type():
    request, body, signer, _ = sign_request()
    request.headers["Content-Type"] = "text/plain"
    with pytest.raises(HttpSignatureError, match="signature"):
        verify_http_message(
            request, body=body, public_keys={signer.key_id: signer.public}
        )


def test_http_signature_rejects_body_mismatch_before_signing():
    request, body, signer, _ = sign_request()
    with pytest.raises(HttpSignatureError, match="does not match"):
        sign_http_message(
            request,
            body=body + b"tamper",
            signer=signer,
            nonce="a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
            created=datetime.now(UTC),
            expires=datetime.now(UTC) + timedelta(minutes=1),
        )


def test_http_signature_requires_short_lived_nonce():
    request = make_request(b"{}")
    signer = LocalEd25519Signer("agent-key")
    now = datetime.now(UTC)
    with pytest.raises(HttpSignatureError, match="nonce"):
        sign_http_message(
            request, body=b"{}", signer=signer, nonce="short",
            created=now, expires=now + timedelta(minutes=1),
        )



def _sign_with_window(created: datetime, expires: datetime):
    body = b'{"action":"transfer","amount_minor":"2500"}'
    request = make_request(body)
    signer = LocalEd25519Signer("spiffe://example.org/agent-a")
    sign_http_message(
        request,
        body=body,
        signer=signer,
        nonce="a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
        created=created,
        expires=expires,
    )
    return request, body, {signer.key_id: signer.public}


@pytest.mark.parametrize("seconds_past", [0, 1, 4])
def test_http_signature_rejects_expired_signature_inside_library_clock_skew(seconds_past):
    now = datetime.now(UTC).replace(microsecond=0)
    expires = now - timedelta(seconds=seconds_past)
    signed, body, keys = _sign_with_window(expires - timedelta(seconds=60), expires)
    with pytest.raises(HttpSignatureError, match="expired"):
        verify_http_message(signed, body=body, public_keys=keys)


def test_http_signature_accepts_signature_before_expiry():
    now = datetime.now(UTC).replace(microsecond=0)
    signed, body, keys = _sign_with_window(now, now + timedelta(seconds=60))
    result = verify_http_message(signed, body=body, public_keys=keys)
    assert result.expires == int((now + timedelta(seconds=60)).timestamp())
