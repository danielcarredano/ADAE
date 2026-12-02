"""Client for ADAE's per-tenant Cloudflare Durable Object trust coordinator.

PostgreSQL remains the canonical revocation/action ledger. This client adds a
strongly consistent per-tenant edge projection and replay admission check; it
never replaces the database's final authorization or action linearization.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import inspect
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .canonical_json import canonicalize_json, parse_json_strict
from .revocation_delivery import RevocationEvent, verify_revocation_ack_jws
from .trust import ed25519_public_key_from_jwk


class CloudflareTrustError(RuntimeError):
    """Base error for the ADAE Cloudflare trust coordinator."""


class CloudflareTrustUnavailable(CloudflareTrustError):
    """The coordinator could not be reached or did not complete the operation."""


class CloudflareTrustProtocolError(CloudflareTrustError):
    """A signed response, tenant binding, or protocol response was invalid."""


class CloudflareTrustReplayDetected(CloudflareTrustError):
    """A different attempt or payload already owns this action JTI."""


@dataclass(frozen=True)
class VerifiedCoordinatorStatus:
    tenant_id: str
    consumer_id: str
    current_epoch: int
    latest_event_digest: str | None
    chain_digest: str | None
    issued_at: int
    expires_at: int
    jti: str


@dataclass(frozen=True)
class VerifiedReplayClaim:
    tenant_id: str
    action_jti: str
    action_digest: str
    delegation_digest: str
    delegation_digests: tuple[str, ...]
    attempt_id: str
    principal_subject: str
    oauth_client_id: str
    executor_id: str
    claim_id: str
    issued_at: int
    retention_until: int
    jti: str


Transport = Callable[
    [str, str, Mapping[str, str], bytes, float],
    tuple[int, bytes] | Awaitable[tuple[int, bytes]],
]


def _now_seconds(clock: Callable[[], datetime | float | int]) -> int:
    value = clock()
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("clock must return a timezone-aware datetime")
        return int(value.astimezone(UTC).timestamp())
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("clock must return a timezone-aware datetime or Unix timestamp")
    return int(value)


def _b64url_decode(value: str, field: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise CloudflareTrustProtocolError(f"{field} is not canonical base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise CloudflareTrustProtocolError(f"{field} is not valid base64url") from exc
    canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if canonical != value:
        raise CloudflareTrustProtocolError(f"{field} is not canonical base64url")
    return raw


def _verify_jws(
    compact_jws: str,
    *,
    public_jwk: Mapping[str, Any],
    expected_key_id: str,
    expected_typ: str,
    max_size: int = 16_384,
) -> Mapping[str, Any]:
    if not isinstance(compact_jws, str) or not 1 <= len(compact_jws) <= max_size:
        raise CloudflareTrustProtocolError("signed coordinator token is missing or too large")
    parts = compact_jws.split(".")
    if len(parts) != 3:
        raise CloudflareTrustProtocolError("signed coordinator token must be compact JWS")
    protected_raw = _b64url_decode(parts[0], "protected header")
    payload_raw = _b64url_decode(parts[1], "payload")
    signature = _b64url_decode(parts[2], "signature")
    header = parse_json_strict(protected_raw)
    payload = parse_json_strict(payload_raw)
    if not isinstance(header, Mapping) or set(header) != {"alg", "kid", "typ"}:
        raise CloudflareTrustProtocolError("signed coordinator header has missing or unknown fields")
    if header.get("alg") != "EdDSA" or header.get("kid") != expected_key_id or header.get("typ") != expected_typ:
        raise CloudflareTrustProtocolError("signed coordinator header algorithm, key or profile mismatch")
    if public_jwk.get("kid") != expected_key_id or public_jwk.get("alg") != "EdDSA" or "d" in public_jwk:
        raise CloudflareTrustProtocolError("configured coordinator public key is invalid or mismatched")
    if len(signature) != 64:
        raise CloudflareTrustProtocolError("signed coordinator Ed25519 signature has the wrong length")
    try:
        ed25519_public_key_from_jwk(public_jwk).verify(signature, f"{parts[0]}.{parts[1]}".encode("ascii"))
    except Exception as exc:
        raise CloudflareTrustProtocolError("signed coordinator token signature verification failed") from exc
    if not isinstance(payload, Mapping):
        raise CloudflareTrustProtocolError("signed coordinator payload must be a JSON object")
    return payload


def _service_request_signature(
    hmac_key: bytes, timestamp: str, method: str, path: str, body: bytes
) -> str:
    message = (
        f"{timestamp}\n{method}\n{path}\n{hashlib.sha256(body).hexdigest()}"
    ).encode()
    return hmac.new(hmac_key, message, hashlib.sha256).hexdigest()


def _iso8601(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("revocation event timestamps must be timezone-aware")
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # The request carries both an HMAC and potentially Cloudflare Access
        # Service Token headers; never forward either across an HTTP redirect.
        return None


def _urllib_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes,
    timeout: float,
) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body if method != "GET" else None, headers=dict(headers), method=method)
    try:
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=timeout) as response:
            return int(response.status), response.read(64 * 1024 + 1)
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(64 * 1024 + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CloudflareTrustUnavailable("Cloudflare trust coordinator request failed") from exc


class CloudflareTrustCoordinator:
    """Revocation consumer and signed-status/replay client for ADAE.

    The hmac_key is raw secret bytes. Cloudflare's Worker secret is the
    standard-Base64 encoding of those exact bytes. Inject a transport for tests;
    the default transport uses stdlib urllib in a thread.
    """

    def __init__(
        self,
        *,
        base_url: str,
        consumer_id: str,
        key_id: str,
        hmac_key: bytes,
        trusted_public_jwk: Mapping[str, Any],
        transport: Transport | None = None,
        access_client_id: str | None = None,
        access_client_secret: str | None = None,
        timeout_seconds: float = 5.0,
        clock: Callable[[], datetime | float | int] | None = None,
        max_clock_skew_seconds: int = 30,
    ) -> None:
        if not isinstance(base_url, str):
            raise TypeError("base_url must be an HTTPS origin")
        parsed = urllib.parse.urlsplit(base_url)
        if (
            parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"})
        ) or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
            raise ValueError("base_url must be an HTTPS origin without credentials, path, query or fragment")
        if not isinstance(consumer_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", consumer_id):
            raise ValueError("consumer_id is invalid")
        if not isinstance(key_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", key_id):
            raise ValueError("key_id is invalid")
        if not isinstance(hmac_key, bytes) or len(hmac_key) < 32:
            raise ValueError("hmac_key must contain at least 32 raw secret bytes")
        if not isinstance(trusted_public_jwk, Mapping):
            raise TypeError("trusted_public_jwk must be a public Ed25519 JWK")
        if trusted_public_jwk.get("kid") != key_id:
            raise ValueError("trusted coordinator key ID does not match key_id")
        try:
            ed25519_public_key_from_jwk(trusted_public_jwk)
        except Exception as exc:
            raise ValueError("trusted_public_jwk is not a valid public Ed25519 key") from exc
        if (access_client_id is None) != (access_client_secret is None):
            raise ValueError("Cloudflare Access client ID and secret must be configured together")
        if access_client_id is not None and (
            not isinstance(access_client_id, str) or not access_client_id
            or not isinstance(access_client_secret, str) or not access_client_secret
        ):
            raise ValueError("Cloudflare Access service credentials must be non-empty strings")
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or not 0.1 <= timeout_seconds <= 30:
            raise ValueError("timeout_seconds must be between 0.1 and 30")
        if isinstance(max_clock_skew_seconds, bool) or not isinstance(max_clock_skew_seconds, int) or not 0 <= max_clock_skew_seconds <= 120:
            raise ValueError("max_clock_skew_seconds must be between 0 and 120")
        self.base_url = base_url.rstrip("/")
        self.consumer_id = consumer_id
        self.key_id = key_id
        self._hmac_key = bytes(hmac_key)
        self._public_jwk = dict(trusted_public_jwk)
        self.transport = transport
        self.access_client_id = access_client_id
        self.access_client_secret = access_client_secret
        self.timeout_seconds = float(timeout_seconds)
        self.clock = clock or (lambda: datetime.now(UTC))
        self.max_clock_skew_seconds = max_clock_skew_seconds

    def _path(self, tenant_id: str, operation: str) -> str:
        if not isinstance(tenant_id, str) or not tenant_id or len(tenant_id) > 128:
            raise ValueError("tenant_id is required and must be <=128 characters")
        return f"/internal/v1/tenants/{urllib.parse.quote(tenant_id, safe='')}/{operation}"

    async def _send(
        self,
        *,
        method: str,
        path: str,
        payload: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any]:
        body = b"" if payload is None else canonicalize_json(dict(payload))
        timestamp = str(_now_seconds(self.clock))
        signature = _service_request_signature(
            self._hmac_key, timestamp, method, path, body
        )
        headers = {
            "x-adae-request-timestamp": timestamp,
            "x-adae-request-signature": signature,
            "accept": "application/json",
        }
        if payload is not None:
            headers["content-type"] = "application/json"
        if self.access_client_id is not None and self.access_client_secret is not None:
            headers["cf-access-client-id"] = self.access_client_id
            headers["cf-access-client-secret"] = self.access_client_secret
        url = self.base_url + path
        try:
            if self.transport is None:
                status, response_body = await asyncio.to_thread(
                    _urllib_transport, method, url, headers, body, self.timeout_seconds
                )
            else:
                result = self.transport(method, url, headers, body, self.timeout_seconds)
                if inspect.isawaitable(result):
                    status, response_body = await result
                else:
                    status, response_body = result
        except CloudflareTrustError:
            raise
        except Exception as exc:
            raise CloudflareTrustUnavailable("Cloudflare trust coordinator request failed") from exc
        if isinstance(status, bool) or not isinstance(status, int) or not isinstance(response_body, bytes):
            raise CloudflareTrustUnavailable("Cloudflare trust coordinator returned an invalid transport response")
        if len(response_body) > 64 * 1024:
            raise CloudflareTrustProtocolError("Cloudflare trust coordinator response exceeds the size limit")
        try:
            parsed = json.loads(response_body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CloudflareTrustProtocolError("Cloudflare trust coordinator returned malformed JSON") from exc
        if not isinstance(parsed, Mapping):
            raise CloudflareTrustProtocolError("Cloudflare trust coordinator response must be a JSON object")
        if status == 409:
            raise CloudflareTrustReplayDetected("Cloudflare trust coordinator rejected a conflicting replay")
        if status >= 500:
            raise CloudflareTrustUnavailable("Cloudflare trust coordinator is unavailable")
        if not 200 <= status < 300:
            raise CloudflareTrustProtocolError("Cloudflare trust coordinator rejected the request")
        return parsed

    async def deliver_revocation(self, event: RevocationEvent) -> str:
        """Apply one source-verified event and return its signed ack JWS."""
        payload = {
            "tenant_id": event.tenant_id,
            "epoch": event.epoch,
            "revoked_digest": event.revoked_digest,
            "reason_code": event.reason_code,
            "effective_at": _iso8601(event.effective_at),
            "event_digest": event.event_digest,
            "previous_epoch_digest": event.previous_epoch_digest,
            "signed_event": event.signed_event,
            "created_at": _iso8601(event.created_at),
        }
        response = await self._send(
            method="POST",
            path=self._path(event.tenant_id, "revocations"),
            payload=payload,
        )
        signed_ack = response.get("signed_ack")
        if not isinstance(signed_ack, str):
            raise CloudflareTrustProtocolError("coordinator response is missing its signed acknowledgement")
        try:
            now_value = self.clock()
            now_datetime = now_value if isinstance(now_value, datetime) else datetime.fromtimestamp(_now_seconds(self.clock), UTC)
            verify_revocation_ack_jws(
                signed_ack,
                trusted_consumer_keys={self.key_id: self._public_jwk},
                expected_tenant_id=event.tenant_id,
                expected_consumer_id=self.consumer_id,
                expected_event_digest=event.event_digest,
                expected_consumer_epoch=event.epoch,
                now=now_datetime,
                max_age_seconds=300,
                clock_skew_seconds=self.max_clock_skew_seconds,
            )
        except Exception as exc:
            raise CloudflareTrustProtocolError("coordinator acknowledgement failed independent verification") from exc
        return signed_ack

    async def get_verified_status(
        self,
        *,
        tenant_id: str,
        expected_epoch: int,
        expected_event_digest: str | None,
        max_age_seconds: int = 5,
    ) -> VerifiedCoordinatorStatus:
        if isinstance(expected_epoch, bool) or not isinstance(expected_epoch, int) or expected_epoch < 0:
            raise ValueError("expected_epoch must be a non-negative integer")
        if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or not 0 <= max_age_seconds <= 5:
            raise ValueError("max_age_seconds must be between 0 and 5")
        if expected_epoch == 0:
            if expected_event_digest is not None:
                raise ValueError("empty canonical revocation head requires a null digest")
        elif not isinstance(expected_event_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_event_digest):
            raise ValueError("non-empty canonical revocation head requires a SHA-256 digest")
        response = await self._send(
            method="GET",
            path=self._path(tenant_id, "status"),
        )
        token = response.get("signed_status")
        claims = _verify_jws(
            token if isinstance(token, str) else "",
            public_jwk=self._public_jwk,
            expected_key_id=self.key_id,
            expected_typ="adae-revocation-status+jws",
        )
        required = {
            "profile", "tenant_id", "consumer_id", "current_epoch", "latest_event_digest",
            "chain_digest", "issued_at", "expires_at", "jti",
        }
        if set(claims) != required or claims.get("profile") != "adae-revocation-status/1":
            raise CloudflareTrustProtocolError("coordinator status claims do not match the status profile")
        if claims.get("tenant_id") != tenant_id or claims.get("consumer_id") != self.consumer_id:
            raise CloudflareTrustProtocolError("coordinator status tenant or consumer binding mismatch")
        epoch = claims.get("current_epoch")
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise CloudflareTrustProtocolError("coordinator status epoch is invalid")
        head = claims.get("latest_event_digest")
        chain_digest = claims.get("chain_digest")
        if epoch == 0:
            if head is not None or chain_digest is not None:
                raise CloudflareTrustProtocolError("empty coordinator history has a non-empty head")
        elif (
            not isinstance(head, str) or not re.fullmatch(r"[a-f0-9]{64}", head)
            or chain_digest != head
        ):
            raise CloudflareTrustProtocolError("coordinator status digest chain is invalid")
        issued = claims.get("issued_at")
        expires = claims.get("expires_at")
        jti = claims.get("jti")
        if any(isinstance(value, bool) or not isinstance(value, int) for value in (issued, expires)):
            raise CloudflareTrustProtocolError("coordinator status timestamps are invalid")
        if not isinstance(jti, str) or not 16 <= len(jti) <= 128:
            raise CloudflareTrustProtocolError("coordinator status JTI is invalid")
        now = _now_seconds(self.clock)
        if issued > now + self.max_clock_skew_seconds or expires <= now:
            raise CloudflareTrustProtocolError("coordinator status is future-dated or expired")
        if expires <= issued or expires - issued > 5 or now - issued > max_age_seconds:
            raise CloudflareTrustProtocolError("coordinator status exceeds the freshness window")
        if epoch != expected_epoch or head != expected_event_digest:
            raise CloudflareTrustProtocolError("coordinator status does not match the canonical PostgreSQL head")
        return VerifiedCoordinatorStatus(
            tenant_id=tenant_id,
            consumer_id=self.consumer_id,
            current_epoch=epoch,
            latest_event_digest=head,
            chain_digest=chain_digest,
            issued_at=issued,
            expires_at=expires,
            jti=jti,
        )

    async def claim_execution(
        self,
        *,
        tenant_id: str,
        action_jti: str,
        action_digest: str,
        delegation_digest: str,
        delegation_digests: list[str] | tuple[str, ...],
        attempt_id: str,
        principal_subject: str,
        oauth_client_id: str,
        executor_id: str,
        retention_seconds: int = 86_400,
    ) -> VerifiedReplayClaim:
        for label, value in (
            ("action_jti", action_jti),
            ("action_digest", action_digest),
            ("delegation_digest", delegation_digest),
        ):
            if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
                raise ValueError(f"{label} must be a lowercase SHA-256 digest")
        if (
            not isinstance(delegation_digests, (list, tuple))
            or not 1 <= len(delegation_digests) <= 64
            or any(not isinstance(item, str) or not re.fullmatch(r"[a-f0-9]{64}", item) for item in delegation_digests)
            or len(set(delegation_digests)) != len(delegation_digests)
            or delegation_digests[-1] != delegation_digest
        ):
            raise ValueError("delegation_digests must be a unique, bounded digest chain ending at delegation_digest")
        for label, value in (
            ("attempt_id", attempt_id),
            ("principal_subject", principal_subject),
            ("oauth_client_id", oauth_client_id),
            ("executor_id", executor_id),
        ):
            if not isinstance(value, str) or not 1 <= len(value) <= 512:
                raise ValueError(f"{label} must contain 1..512 characters")
        if isinstance(retention_seconds, bool) or not isinstance(retention_seconds, int) or not 1 <= retention_seconds <= 7 * 24 * 60 * 60:
            raise ValueError("retention_seconds must be between 1 and 604800")
        now = _now_seconds(self.clock)
        payload = {
            "tenant_id": tenant_id,
            "action_jti": action_jti,
            "action_digest": action_digest,
            "delegation_digest": delegation_digest,
            "delegation_digests": list(delegation_digests),
            "attempt_id": attempt_id,
            "principal_subject": principal_subject,
            "oauth_client_id": oauth_client_id,
            "executor_id": executor_id,
            "retention_until": now + retention_seconds,
        }
        response = await self._send(
            method="POST",
            path=self._path(tenant_id, "replay-claims"),
            payload=payload,
        )
        token = response.get("signed_claim")
        claims = _verify_jws(
            token if isinstance(token, str) else "",
            public_jwk=self._public_jwk,
            expected_key_id=self.key_id,
            expected_typ="adae-replay-claim+jws",
        )
        required = {
            "profile", "tenant_id", "action_jti", "action_digest", "delegation_digest", "delegation_digests", "attempt_id",
            "principal_subject", "oauth_client_id", "executor_id", "claim_id",
            "issued_at", "expires_at", "retention_until", "jti",
        }
        if set(claims) != required or claims.get("profile") != "adae-replay-claim/1":
            raise CloudflareTrustProtocolError("coordinator replay claim does not match the replay profile")
        expected = {
            "tenant_id": tenant_id,
            "action_jti": action_jti,
            "action_digest": action_digest,
            "delegation_digest": delegation_digest,
            "delegation_digests": list(delegation_digests),
            "attempt_id": attempt_id,
            "principal_subject": principal_subject,
            "oauth_client_id": oauth_client_id,
            "executor_id": executor_id,
        }
        if any(claims.get(name) != value for name, value in expected.items()):
            raise CloudflareTrustProtocolError("coordinator replay claim identity binding mismatch")
        claim_id = claims.get("claim_id")
        issued = claims.get("issued_at")
        expires = claims.get("expires_at")
        retention_until = claims.get("retention_until")
        jti = claims.get("jti")
        if not isinstance(claim_id, str) or not 1 <= len(claim_id) <= 128:
            raise CloudflareTrustProtocolError("coordinator replay claim ID is invalid")
        if any(isinstance(value, bool) or not isinstance(value, int) for value in (issued, expires, retention_until)):
            raise CloudflareTrustProtocolError("coordinator replay claim timestamps are invalid")
        if (
            issued > now + self.max_clock_skew_seconds
            or expires <= now
            or expires <= issued
            or expires - issued > 5
            or now - issued > 5
            or retention_until <= now
            or retention_until > issued + 7 * 24 * 60 * 60
        ):
            raise CloudflareTrustProtocolError("coordinator replay claim is stale, expired or outside its retention window")
        if not isinstance(jti, str) or not 16 <= len(jti) <= 128:
            raise CloudflareTrustProtocolError("coordinator replay claim JTI is invalid")
        if response.get("claim_id") != claim_id:
            raise CloudflareTrustProtocolError("coordinator replay response claim ID differs from the signed claim")
        return VerifiedReplayClaim(
            tenant_id=tenant_id,
            action_jti=action_jti,
            action_digest=action_digest,
            delegation_digest=delegation_digest,
            delegation_digests=tuple(delegation_digests),
            attempt_id=attempt_id,
            principal_subject=principal_subject,
            oauth_client_id=oauth_client_id,
            executor_id=executor_id,
            claim_id=claim_id,
            issued_at=issued,
            retention_until=retention_until,
            jti=jti,
        )
