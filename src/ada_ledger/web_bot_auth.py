"""Ed25519 Web Bot Auth with pinned directory keys and no network discovery."""

from __future__ import annotations

import base64
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from http_message_signatures import HTTPMessageSigner, HTTPMessageVerifier, algorithms

from .http_signatures import HttpSignatureError, _Ed25519PublicKeyResolver
from .trust import ed25519_public_key_from_jwk, jwk_thumbprint

WEB_BOT_AUTH_TAG = "web-bot-auth"
_LABEL = "sig1"
_MAX_AGE = timedelta(hours=24)
_HTTPS_URI = re.compile(r"https://[a-zA-Z0-9_.~:/?\[\]@!$&'()*+,;=%-]+")


@dataclass(frozen=True)
class WebBotIdentity:
    """Proof of possession for an explicitly configured directory and key."""

    agent_url: str
    key_id: str
    created: int
    expires: int


def _agent_item(url: str) -> str:
    if not isinstance(url, str) or not _HTTPS_URI.fullmatch(url):
        raise HttpSignatureError("Signature-Agent must be an absolute HTTPS directory URL")
    try:
        parsed = urlsplit(url)
        if not parsed.hostname or parsed.username is not None or parsed.password is not None:
            raise ValueError("Invalid directory authority")
        _ = parsed.port
    except ValueError as exc:
        raise HttpSignatureError("Invalid Signature-Agent directory authority") from exc
    return f'"{url}"'


def _require_https(request: Any) -> None:
    try:
        url = urlsplit(str(request.url))
    except ValueError as exc:
        raise HttpSignatureError("Invalid Web Bot Auth request URL") from exc
    if url.scheme != "https" or not url.hostname:
        raise HttpSignatureError("Web Bot Auth requires an HTTPS request")


def sign_web_bot_request(
    request: Any, *, agent_url: str, private_key: Ed25519PrivateKey
) -> None:
    """Sign a prepared request's method and target URI for Web Bot Auth.

    This is agent identification; it does not sign a body or authorize an action.
    """
    _require_https(request)
    agent_item = _agent_item(agent_url)
    if {"signature", "signature-input", "signature-agent"} & {name.lower() for name in request.headers}:
        raise HttpSignatureError("Web Bot Auth signing requires an unsigned request")
    public_jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(private_key.public_key().public_bytes_raw()).rstrip(b"=").decode("ascii"),
    }
    created = datetime.now(UTC)
    signer = HTTPMessageSigner(signature_algorithm=algorithms.ED25519)
    request.headers["Signature-Agent"] = f"{_LABEL}={agent_item}"
    try:
        prepared = signer.prepare(
            request,
            key_id=jwk_thumbprint(public_jwk),
            created=created,
            expires=created + timedelta(minutes=2),
            tag=WEB_BOT_AUTH_TAG,
            label=_LABEL,
            covered_component_ids=("@method", "@target-uri", f'"signature-agent";key="{_LABEL}"'),
        )
        signer.apply(request, prepared, private_key.sign(prepared.signature_base))
    except Exception:
        del request.headers["Signature-Agent"]
        raise


def verify_web_bot_request(
    request: Any,
    *,
    expected_agent_url: str,
    trusted_public_jwks: Iterable[Mapping[str, Any]],
    allow_legacy_signature_agent: bool = False,
) -> WebBotIdentity:
    """Verify one Ed25519 signature using keys pinned to the expected URL.

    The caller must supply only keys configured for this exact URL. No URL is
    fetched and there is no body integrity, replay detection or action decision.
    """
    _require_https(request)
    expected_item = _agent_item(expected_agent_url)
    try:
        keys = {jwk_thumbprint(jwk): ed25519_public_key_from_jwk(jwk) for jwk in trusted_public_jwks}
        verifier = HTTPMessageVerifier(
            signature_algorithm=algorithms.ED25519, key_resolver=_Ed25519PublicKeyResolver(keys)
        )
        results = verifier.verify(request, expect_tag=WEB_BOT_AUTH_TAG, max_age=_MAX_AGE)
    except Exception as exc:
        raise HttpSignatureError("Web Bot Auth signature or trusted key verification failed") from exc
    if len(results) != 1:
        raise HttpSignatureError("Exactly one Web Bot Auth signature is required")
    result = results[0]
    covered = result.covered_components
    if not {'"@authority"', '"@target-uri"'} & covered.keys():
        raise HttpSignatureError("Web Bot Auth signature must cover authority or target URI")
    matches_dictionary = covered.get(f'"signature-agent";key="{result.label}"') == expected_item
    matches_legacy = allow_legacy_signature_agent and covered.get('"signature-agent"') == expected_item
    if not (matches_dictionary or matches_legacy):
        raise HttpSignatureError("Signature does not bind its label to the expected Signature-Agent URL")
    created, expires = result.parameters.get("created"), result.parameters.get("expires")
    if type(created) is not int or type(expires) is not int or expires <= created:
        raise HttpSignatureError("Web Bot Auth signature must have a valid expiration")
    return WebBotIdentity(expected_agent_url, result.parameters["keyid"], created, expires)
