from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from http_message_signatures import (
    HTTPMessageSigner,
    HTTPMessageVerifier,
    HTTPSignatureKeyResolver,
    algorithms,
)


class HttpSignatureError(ValueError):
    """An ADAE RFC 9421 HTTP message signature is invalid or incomplete."""


ADAE_HTTP_SIGNATURE_TAG = "adae-action-evidence-v1"
ADAE_HTTP_SIGNATURE_LABEL = "adae1"
ADAE_HTTP_COVERED_COMPONENTS = (
    "@method",
    "@authority",
    "@target-uri",
    "content-type",
    "content-digest",
)
_NONCE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{22,128}$")


@dataclass(frozen=True)
class HttpSignatureResult:
    key_id: str
    nonce: str
    created: int
    expires: int
    tag: str
    body_sha256: str
    covered_components: tuple[str, ...]


class _Ed25519PublicKeyResolver(HTTPSignatureKeyResolver):
    def __init__(self, public_keys: Mapping[str, Any]):
        self._public_keys = dict(public_keys)

    def resolve_public_key(self, key_id: str):
        try:
            return self._public_keys[key_id]
        except KeyError as exc:
            raise HttpSignatureError(f"HTTP signature key ID is not trusted: {key_id}") from exc

    def resolve_private_key(self, key_id: str):
        raise HttpSignatureError("verification resolver never exposes private signing keys")


def _validate_message_body(message: Any, body: bytes) -> None:
    if not isinstance(body, bytes):
        raise TypeError("HTTP message body must be bytes")
    message_body = getattr(message, "body", None)
    if message_body is not None and message_body != body:
        raise HttpSignatureError("supplied body does not match the message object's body")


def sign_http_message(
    message: Any,
    *,
    body: bytes,
    signer: Any,
    nonce: str,
    created: datetime,
    expires: datetime,
) -> HttpSignatureResult:
    """Sign a prepared HTTP request with an external Ed25519 signer such as AWS KMS.

    The returned nonce must be consumed atomically by the action ledger before
    the request's action is accepted. HTTP signatures alone do not prevent replay.
    """
    _validate_message_body(message, body)
    if not isinstance(nonce, str) or not _NONCE_PATTERN.fullmatch(nonce):
        raise HttpSignatureError("nonce must be 22..128 base64url characters")
    if created.tzinfo is None or expires.tzinfo is None:
        raise ValueError("created and expires must be timezone-aware")
    created_utc = created.astimezone(UTC)
    expires_utc = expires.astimezone(UTC)
    lifetime = (expires_utc - created_utc).total_seconds()
    if lifetime < 1 or lifetime > 600:
        raise HttpSignatureError("HTTP signature lifetime must be between 1 and 600 seconds")
    if getattr(signer, "algorithm", None) != "EdDSA":
        raise HttpSignatureError("external signer must explicitly identify its algorithm as EdDSA")
    key_id = getattr(signer, "kid", None) or getattr(signer, "key_id", None)
    if not isinstance(key_id, str) or not key_id:
        raise HttpSignatureError("external signer must expose a stable key ID or kid")

    http_signer = HTTPMessageSigner(signature_algorithm=algorithms.ED25519)
    prepared = http_signer.prepare(
        message,
        key_id=key_id,
        created=created_utc,
        expires=expires_utc,
        nonce=nonce,
        tag=ADAE_HTTP_SIGNATURE_TAG,
        label=ADAE_HTTP_SIGNATURE_LABEL,
        covered_component_ids=ADAE_HTTP_COVERED_COMPONENTS,
        body=body,
    )
    signature = signer.sign(prepared.signature_base)
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise HttpSignatureError("Ed25519 signer did not return a 64-byte signature")
    verify = getattr(signer, "verify", None)
    if not callable(verify):
        raise HttpSignatureError("external signer must expose local public-key verification")
    if not verify(prepared.signature_base, signature):
        raise HttpSignatureError("external signer returned a signature that fails local verification")
    http_signer.apply(message, prepared, signature)
    return HttpSignatureResult(
        key_id=key_id,
        nonce=nonce,
        created=int(created_utc.timestamp()),
        expires=int(expires_utc.timestamp()),
        tag=ADAE_HTTP_SIGNATURE_TAG,
        body_sha256=hashlib.sha256(body).hexdigest(),
        covered_components=ADAE_HTTP_COVERED_COMPONENTS,
    )


def verify_http_message(
    message: Any,
    *,
    body: bytes,
    public_keys: Mapping[str, Any],
    max_age_seconds: int = 300,
    expected_tag: str = ADAE_HTTP_SIGNATURE_TAG,
) -> HttpSignatureResult:
    """Verify RFC 9421 coverage and body digest against trusted Ed25519 keys.

    Returns the signed nonce for the caller to consume in the same PostgreSQL
    transaction that accepts the action. No replay state is stored in this helper.
    """
    _validate_message_body(message, body)
    if not isinstance(max_age_seconds, int) or isinstance(max_age_seconds, bool) or not 1 <= max_age_seconds <= 600:
        raise ValueError("max_age_seconds must be an integer between 1 and 600")
    if not isinstance(expected_tag, str) or not expected_tag:
        raise ValueError("expected_tag must be a non-empty string")
    if not public_keys:
        raise HttpSignatureError("at least one trusted public key is required")

    resolver = _Ed25519PublicKeyResolver(public_keys)
    verifier = HTTPMessageVerifier(
        signature_algorithm=algorithms.ED25519,
        key_resolver=resolver,
    )
    try:
        results = verifier.verify(
            message,
            max_age=timedelta(seconds=max_age_seconds),
            expect_tag=expected_tag,
            require_components=ADAE_HTTP_COVERED_COMPONENTS,
            body=body,
        )
    except Exception as exc:
        raise HttpSignatureError("HTTP message signature, component coverage, or body digest failed") from exc
    if len(results) != 1:
        raise HttpSignatureError("exactly one matching ADAE HTTP signature is required")
    result = results[0]
    params = result.parameters
    key_id = params.get("keyid")
    nonce = result.nonce
    created = params.get("created")
    expires = params.get("expires")
    tag = params.get("tag")
    if not isinstance(key_id, str) or not key_id:
        raise HttpSignatureError("verified HTTP signature is missing keyid")
    if not isinstance(nonce, str) or not _NONCE_PATTERN.fullmatch(nonce):
        raise HttpSignatureError("verified HTTP signature is missing a valid nonce")
    if not isinstance(created, int) or isinstance(created, bool):
        raise HttpSignatureError("verified HTTP signature is missing created")
    if not isinstance(expires, int) or isinstance(expires, bool):
        raise HttpSignatureError("verified HTTP signature is missing expires")
    if tag != expected_tag:
        raise HttpSignatureError("verified HTTP signature tag mismatch")
    if expires <= created or expires - created > max_age_seconds:
        raise HttpSignatureError("verified HTTP signature has an invalid lifetime")
    # The RFC 9421 library allows a few seconds of clock skew past expires.
    # ADAE treats expires as a hard limit so this helper is strict on its own
    # and does not rely on the ledger's nonce expiry to reject a stale request.
    if int(datetime.now(UTC).timestamp()) >= expires:
        raise HttpSignatureError("verified HTTP signature has expired")
    if result.body != body:
        raise HttpSignatureError("verified body bytes do not match the supplied request body")
    return HttpSignatureResult(
        key_id=key_id,
        nonce=nonce,
        created=created,
        expires=expires,
        tag=tag,
        body_sha256=hashlib.sha256(body).hexdigest(),
        covered_components=ADAE_HTTP_COVERED_COMPONENTS,
    )

