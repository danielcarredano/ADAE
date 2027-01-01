from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import re
import secrets
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from .canonical_json import canonicalize_json, parse_json_strict
from .trust import ed25519_public_key_from_jwk


class RevocationDeliveryError(RuntimeError):
    """A revocation event or consumer acknowledgement failed verification/delivery."""


REVOCATION_STALE = "revocation_stale"
REVOCATION_UNREACHABLE = "revocation_unreachable"
REVOCATION_STATUS_UNKNOWN = "status_unknown"
REVOCATION_AVAILABILITY_CLASS = "availability"


class RevocationFreshnessError(RevocationDeliveryError):
    """A consumer's durable revocation view is incomplete, corrupt, or too old.

    Every freshness failure is fail closed and belongs to the availability
    outcome class. ``reason_code`` separates a status that is too old
    (``revocation_stale``) from one whose source could not be reached
    (``revocation_unreachable``) and from one that is missing, malformed,
    future-dated or internally inconsistent (``status_unknown``).
    """

    outcome_class = REVOCATION_AVAILABILITY_CLASS

    def __init__(self, message: str, *, reason_code: str = REVOCATION_STATUS_UNKNOWN) -> None:
        if reason_code not in {REVOCATION_STALE, REVOCATION_UNREACHABLE, REVOCATION_STATUS_UNKNOWN}:
            raise ValueError("unsupported revocation freshness reason code")
        super().__init__(message)
        self.reason_code = reason_code


class RevocationStatusStaleError(RevocationFreshnessError):
    """The revocation status is at or beyond its maximum age, or lags the durable head."""

    def __init__(self, message: str) -> None:
        super().__init__(message, reason_code=REVOCATION_STALE)


class RevocationStatusUnreachableError(RevocationFreshnessError):
    """The revocation status source could not be reached to refresh a stale view."""

    def __init__(self, message: str) -> None:
        super().__init__(message, reason_code=REVOCATION_UNREACHABLE)


_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_ACK_PROFILE = "adae-revocation-ack/1"
_ACK_TYP = "adae-revocation-ack+jws"


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode(value: str, field: str) -> bytes:
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise RevocationDeliveryError(f"{field} is not canonical base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise RevocationDeliveryError(f"{field} is not valid base64url") from exc
    if _encode(raw) != value:
        raise RevocationDeliveryError(f"{field} is not canonical base64url")
    return raw


def _require_digest(value: str, field: str) -> None:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{field} must be a lowercase SHA-256 hex digest")


@dataclass(frozen=True)
class RevocationEvent:
    """One durable, tenant-scoped revocation event returned by the ledger."""

    tenant_id: str
    epoch: int
    revoked_digest: str
    reason_code: str
    effective_at: datetime
    event_digest: str
    previous_epoch_digest: str | None
    signed_event: str
    created_at: datetime

    def __post_init__(self) -> None:
        if not self.tenant_id:
            raise ValueError("tenant_id is required")
        if isinstance(self.epoch, bool) or not isinstance(self.epoch, int) or self.epoch < 1:
            raise ValueError("epoch must be a positive integer")
        _require_digest(self.revoked_digest, "revoked_digest")
        _require_digest(self.event_digest, "event_digest")
        if self.previous_epoch_digest is not None:
            _require_digest(self.previous_epoch_digest, "previous_epoch_digest")
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", self.reason_code or ""):
            raise ValueError("reason_code is invalid")
        if not isinstance(self.signed_event, str) or not 16 <= len(self.signed_event) <= 65536:
            raise ValueError("signed_event must contain 16..65536 characters")
        for field, value in (("effective_at", self.effective_at), ("created_at", self.created_at)):
            if not isinstance(value, datetime) or value.tzinfo is None:
                raise ValueError(f"{field} must be timezone-aware")


@dataclass(frozen=True)
class RevocationDeliveryClaim:
    """One queue item leased to exactly one worker instance."""

    delivery_id: str
    consumer_id: str
    worker_id: str
    event: RevocationEvent
    attempt_count: int
    lease_until: datetime

    def __post_init__(self) -> None:
        if not self.delivery_id or not self.consumer_id or not self.worker_id:
            raise ValueError("delivery_id, consumer_id and worker_id are required")
        if isinstance(self.attempt_count, bool) or not isinstance(self.attempt_count, int) or self.attempt_count < 1:
            raise ValueError("attempt_count must be a positive integer")
        if self.lease_until.tzinfo is None:
            raise ValueError("lease_until must be timezone-aware")


@dataclass(frozen=True)
class RevocationDeliveryHealth:
    """Point-in-time queue summary returned directly by PostgreSQL."""

    pending_count: int
    in_flight_count: int
    expired_lease_count: int
    delivered_count: int
    dead_letter_count: int
    oldest_pending_at: datetime | None
    next_attempt_at: datetime | None
    checked_at: datetime


@dataclass(frozen=True)
class VerifiedRevocationAck:
    tenant_id: str
    consumer_id: str
    event_digest: str
    consumer_epoch: int
    issued_at: int
    jti: str
    key_id: str


@dataclass(frozen=True)
class RevocationFreshnessStatus:
    """Database-derived consumer watermark; callers must enforce its cache TTL."""

    tenant_id: str
    consumer_id: str
    current_epoch: int
    acknowledged_epoch: int
    latest_event_digest: str | None
    checked_at: datetime
    history_integrity_ok: bool
    pending_epoch: int | None
    last_ack_received_at: datetime | None

    def assert_fresh(
        self,
        *,
        max_cache_age_seconds: int = 5,
        now: datetime | None = None,
        clock_skew_seconds: int = 30,
        refresh_reachable: bool = True,
    ) -> None:
        """Reject stale, incomplete, future-dated, or internally inconsistent state.

        The checked_at field must come directly from the trusted ledger query. Do
        not deserialize a client-provided status and treat it as authoritative.

        Freshness is the half-open interval ``0 <= age < max_cache_age_seconds``.
        An age equal to the maximum is stale. When the status is stale and the
        caller reports that its refresh source was unreachable, the error carries
        ``revocation_unreachable`` instead of ``revocation_stale``.
        """
        if isinstance(max_cache_age_seconds, bool) or not isinstance(max_cache_age_seconds, int) or max_cache_age_seconds < 0:
            raise ValueError("max_cache_age_seconds must be a non-negative integer")
        if isinstance(clock_skew_seconds, bool) or not isinstance(clock_skew_seconds, int) or clock_skew_seconds < 0:
            raise ValueError("clock_skew_seconds must be a non-negative integer")
        if not isinstance(refresh_reachable, bool):
            raise TypeError("refresh_reachable must be a boolean")
        current = now or datetime.now(UTC)
        if current.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        if self.checked_at.tzinfo is None:
            raise RevocationFreshnessError("ledger freshness check has no timezone")
        if not self.history_integrity_ok:
            raise RevocationFreshnessError("revocation epoch history is incomplete or inconsistent")
        if self.current_epoch < 0 or self.acknowledged_epoch < 0:
            raise RevocationFreshnessError("revocation watermark contains a negative epoch")
        if self.acknowledged_epoch > self.current_epoch:
            raise RevocationFreshnessError("consumer watermark is ahead of the durable revocation head")
        if self.acknowledged_epoch != self.current_epoch:
            message = (
                f"consumer has acknowledged through epoch {self.acknowledged_epoch}; "
                f"durable epoch {self.current_epoch} is not fully applied"
            )
            if not refresh_reachable:
                raise RevocationStatusUnreachableError(message)
            raise RevocationStatusStaleError(message)
        if self.current_epoch == 0 and self.latest_event_digest is not None:
            raise RevocationFreshnessError("empty revocation history has a non-empty head digest")
        if self.current_epoch > 0:
            try:
                _require_digest(self.latest_event_digest or "", "latest_event_digest")
            except ValueError as exc:
                raise RevocationFreshnessError("durable revocation head digest is invalid") from exc
        age = (current.astimezone(UTC) - self.checked_at.astimezone(UTC)).total_seconds()
        if age < -clock_skew_seconds:
            raise RevocationFreshnessError("ledger freshness check is unexpectedly future-dated")
        age = max(0.0, age)  # Within clock skew, a future reading has age zero.
        if age >= max_cache_age_seconds:
            message = (
                f"revocation status cache age {int(age)}s is not below {max_cache_age_seconds}s"
            )
            if not refresh_reachable:
                raise RevocationStatusUnreachableError(message)
            raise RevocationStatusStaleError(message)


@dataclass(frozen=True)
class VerifiedRevocationEpochChain:
    """Verified contiguous epoch/event snapshot for one tenant."""

    tenant_id: str
    current_epoch: int
    head_digest: str | None
    chain_digest: str
    event_count: int


@dataclass(frozen=True)
class RevocationEpochChainSnapshot:
    """One-statement PostgreSQL snapshot suitable for independent verification."""

    tenant_id: str
    epochs: tuple[Mapping[str, Any], ...]
    events: tuple[Mapping[str, Any], ...]
    checked_at: datetime

    def as_json(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "epochs": [dict(item) for item in self.epochs],
            "events": [dict(item) for item in self.events],
        }


def verify_revocation_epoch_chain(
    *, tenant_id: str, epochs: Sequence[Mapping[str, Any]], events: Sequence[Mapping[str, Any]],
    max_records: int = 1_000_000,
) -> VerifiedRevocationEpochChain:
    """Verify contiguous tenant epochs, previous-event links and event-row parity.

    Inputs must be ordered ascending by epoch and originate from one consistent
    trusted ledger snapshot. This verifies the exported rows; it does not prove
    that the source database itself was honest or that a consumer applied them.
    """
    if not isinstance(tenant_id, str) or not tenant_id:
        raise RevocationFreshnessError("epoch-chain tenant ID is required")
    if not isinstance(max_records, int) or isinstance(max_records, bool) or max_records < 0:
        raise ValueError("max_records must be a non-negative integer")
    if not isinstance(epochs, Sequence) or isinstance(epochs, (str, bytes)):
        raise RevocationFreshnessError("epoch rows must be an ordered sequence")
    if not isinstance(events, Sequence) or isinstance(events, (str, bytes)):
        raise RevocationFreshnessError("event rows must be an ordered sequence")
    if len(epochs) > max_records or len(events) > max_records:
        raise RevocationFreshnessError("epoch-chain snapshot exceeds the configured record limit")
    if len(epochs) != len(events):
        raise RevocationFreshnessError("epoch and event row counts differ")

    projection: list[dict[str, Any]] = []
    seen_digests: set[str] = set()
    previous_digest: str | None = None
    for index, (epoch_row, event_row) in enumerate(zip(epochs, events, strict=True), start=1):
        if not isinstance(epoch_row, Mapping) or set(epoch_row) != {
            "tenant_id", "epoch", "event_digest", "previous_epoch_digest"
        }:
            raise RevocationFreshnessError("epoch row has an invalid field set")
        if not isinstance(event_row, Mapping) or set(event_row) != {"tenant_id", "epoch", "event_digest"}:
            raise RevocationFreshnessError("event row has an invalid field set")
        if epoch_row["tenant_id"] != tenant_id or event_row["tenant_id"] != tenant_id:
            raise RevocationFreshnessError("epoch-chain snapshot contains a cross-tenant row")
        epoch = epoch_row["epoch"]
        event_epoch = event_row["epoch"]
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch != index:
            raise RevocationFreshnessError("epoch history is not contiguous from epoch one")
        if isinstance(event_epoch, bool) or not isinstance(event_epoch, int) or event_epoch != epoch:
            raise RevocationFreshnessError("event row does not match its epoch row")
        digest = epoch_row["event_digest"]
        event_digest = event_row["event_digest"]
        try:
            _require_digest(digest, "event_digest")
        except ValueError as exc:
            raise RevocationFreshnessError("epoch event digest is invalid") from exc
        if event_digest != digest:
            raise RevocationFreshnessError("event table digest does not match epoch table digest")
        if digest in seen_digests:
            raise RevocationFreshnessError("duplicate event digest appears in epoch history")
        seen_digests.add(digest)
        previous = epoch_row["previous_epoch_digest"]
        if index == 1:
            if previous is not None:
                raise RevocationFreshnessError("first epoch must not have a previous digest")
        elif previous != previous_digest:
            raise RevocationFreshnessError("epoch previous digest does not match the prior event")
        if previous is not None:
            try:
                _require_digest(previous, "previous_epoch_digest")
            except ValueError as exc:
                raise RevocationFreshnessError("previous epoch digest is invalid") from exc
        projection.append({"epoch": epoch, "event_digest": digest, "previous_epoch_digest": previous})
        previous_digest = digest

    canonical = canonicalize_json(projection)
    chain_digest = hashlib.sha256(canonical).hexdigest()
    return VerifiedRevocationEpochChain(
        tenant_id=tenant_id,
        current_epoch=len(epochs),
        head_digest=previous_digest,
        chain_digest=chain_digest,
        event_count=len(events),
    )


class RevocationAckSigner(Protocol):
    kid: str

    def sign(self, message: bytes) -> bytes: ...


class RevocationConsumer(Protocol):
    consumer_id: str

    async def deliver_revocation(self, event: RevocationEvent) -> str:
        """Apply idempotently, then return a signed acknowledgement JWS."""


class RevocationLedger(Protocol):
    async def claim_revocation_deliveries(
        self, *, tenant_id: str, consumer_id: str, worker_id: str,
        batch_size: int = 50, lease_seconds: int = 60,
    ) -> list[RevocationDeliveryClaim]: ...

    async def get_active_revocation_consumer_keys(
        self, *, tenant_id: str, consumer_id: str
    ) -> dict[str, Mapping[str, Any]]: ...

    async def complete_revocation_delivery(
        self, *, claim: RevocationDeliveryClaim, ack_digest: str, signed_ack: str
    ) -> str: ...

    async def fail_revocation_delivery(
        self, *, claim: RevocationDeliveryClaim, error_code: str,
        error_digest: str, retry_after_seconds: int, max_attempts: int = 12,
    ) -> str: ...

    async def get_revocation_delivery_health(
        self, *, tenant_id: str, consumer_id: str | None = None
    ) -> RevocationDeliveryHealth: ...

    async def get_revocation_freshness(
        self, *, tenant_id: str, consumer_id: str
    ) -> RevocationFreshnessStatus: ...


@dataclass(frozen=True)
class ConsumerDeliveryResult:
    tenant_id: str
    consumer_id: str
    attempted: int
    acknowledged: int
    retried: int
    dead_lettered: int
    current_epoch: int
    acknowledged_epoch: int
    is_fresh: bool


def create_revocation_ack_jws(
    *,
    signer: RevocationAckSigner,
    key_id: str,
    tenant_id: str,
    consumer_id: str,
    event_digest: str,
    consumer_epoch: int,
    issued_at: datetime | None = None,
    jti: str | None = None,
) -> str:
    """Create an EdDSA acknowledgement binding the exact event and epoch."""
    if not key_id or not tenant_id or not consumer_id:
        raise ValueError("key_id, tenant_id, and consumer_id are required")
    _require_digest(event_digest, "event_digest")
    if isinstance(consumer_epoch, bool) or not isinstance(consumer_epoch, int) or consumer_epoch < 1:
        raise ValueError("consumer_epoch must be a positive integer")
    if getattr(signer, "kid", key_id) != key_id:
        raise ValueError("signer key ID does not match protected JWS kid")
    current = issued_at or datetime.now(UTC)
    if current.tzinfo is None:
        raise ValueError("issued_at must be timezone-aware")
    header = {"alg": "EdDSA", "kid": key_id, "typ": _ACK_TYP}
    payload = {
        "profile": _ACK_PROFILE,
        "tenant_id": tenant_id,
        "consumer_id": consumer_id,
        "event_digest": event_digest,
        "consumer_epoch": consumer_epoch,
        "issued_at": int(current.astimezone(UTC).timestamp()),
        "jti": jti or secrets.token_urlsafe(24),
    }
    protected = _encode(canonicalize_json(header))
    encoded_payload = _encode(canonicalize_json(payload))
    signing_input = f"{protected}.{encoded_payload}".encode("ascii")
    signature = signer.sign(signing_input)
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise RevocationDeliveryError("Ed25519 signer did not return a 64-byte signature")
    return f"{protected}.{encoded_payload}.{_encode(signature)}"


def verify_revocation_ack_jws(
    compact_jws: str,
    *,
    trusted_consumer_keys: Mapping[str, Mapping[str, Any]],
    expected_tenant_id: str,
    expected_consumer_id: str,
    expected_event_digest: str,
    expected_consumer_epoch: int,
    now: datetime | None = None,
    max_age_seconds: int = 300,
    clock_skew_seconds: int = 30,
) -> VerifiedRevocationAck:
    """Verify the consumer's EdDSA acknowledgement and exact event binding."""
    if not isinstance(compact_jws, str) or len(compact_jws) > 8192:
        raise RevocationDeliveryError("revocation acknowledgement JWS is missing or too large")
    parts = compact_jws.split(".")
    if len(parts) != 3:
        raise RevocationDeliveryError("revocation acknowledgement must be compact JWS")
    header = parse_json_strict(_decode(parts[0], "protected header"))
    payload = parse_json_strict(_decode(parts[1], "payload"))
    signature = _decode(parts[2], "signature")
    if not isinstance(header, dict) or set(header) != {"alg", "kid", "typ"}:
        raise RevocationDeliveryError("revocation acknowledgement header has unexpected fields")
    if header.get("alg") != "EdDSA" or header.get("typ") != _ACK_TYP:
        raise RevocationDeliveryError("unsupported revocation acknowledgement JWS profile")
    key_id = header.get("kid")
    if not isinstance(key_id, str) or not key_id:
        raise RevocationDeliveryError("revocation acknowledgement key ID is missing")
    jwk = trusted_consumer_keys.get(key_id)
    if not isinstance(jwk, Mapping):
        raise RevocationDeliveryError("revocation acknowledgement key is not trusted")
    if jwk.get("kid", key_id) != key_id or jwk.get("alg", "EdDSA") != "EdDSA":
        raise RevocationDeliveryError("trusted acknowledgement JWK key ID or algorithm mismatch")
    if len(signature) != 64:
        raise RevocationDeliveryError("revocation acknowledgement signature must be 64 bytes")
    try:
        public_key = ed25519_public_key_from_jwk(jwk)
        public_key.verify(signature, f"{parts[0]}.{parts[1]}".encode("ascii"))
    except Exception as exc:
        raise RevocationDeliveryError("revocation acknowledgement signature did not verify") from exc

    required = {
        "profile", "tenant_id", "consumer_id", "event_digest", "consumer_epoch", "issued_at", "jti"
    }
    if not isinstance(payload, dict) or set(payload) != required:
        raise RevocationDeliveryError("revocation acknowledgement payload has missing or unknown fields")
    if payload.get("profile") != _ACK_PROFILE:
        raise RevocationDeliveryError("unsupported revocation acknowledgement payload profile")
    if payload.get("tenant_id") != expected_tenant_id:
        raise RevocationDeliveryError("revocation acknowledgement tenant mismatch")
    if payload.get("consumer_id") != expected_consumer_id:
        raise RevocationDeliveryError("revocation acknowledgement consumer mismatch")
    if payload.get("event_digest") != expected_event_digest:
        raise RevocationDeliveryError("revocation acknowledgement event digest mismatch")
    if payload.get("consumer_epoch") != expected_consumer_epoch:
        raise RevocationDeliveryError("revocation acknowledgement epoch mismatch")
    issued = payload.get("issued_at")
    jti = payload.get("jti")
    if isinstance(issued, bool) or not isinstance(issued, int) or issued < 0:
        raise RevocationDeliveryError("revocation acknowledgement issued_at must be a non-negative integer")
    if not isinstance(jti, str) or not 16 <= len(jti) <= 128:
        raise RevocationDeliveryError("revocation acknowledgement jti must contain 16..128 characters")
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds < 1:
        raise ValueError("max_age_seconds must be a positive integer")
    if isinstance(clock_skew_seconds, bool) or not isinstance(clock_skew_seconds, int) or clock_skew_seconds < 0:
        raise ValueError("clock_skew_seconds must be a non-negative integer")
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    current_epoch = int(current.astimezone(UTC).timestamp())
    if issued > current_epoch + clock_skew_seconds:
        raise RevocationDeliveryError("revocation acknowledgement is future-dated")
    if current_epoch - issued > max_age_seconds:
        raise RevocationDeliveryError("revocation acknowledgement has expired")
    _require_digest(expected_event_digest, "expected_event_digest")
    return VerifiedRevocationAck(
        tenant_id=expected_tenant_id,
        consumer_id=expected_consumer_id,
        event_digest=expected_event_digest,
        consumer_epoch=expected_consumer_epoch,
        issued_at=issued,
        jti=jti,
        key_id=key_id,
    )


def assert_revocation_event_claims(event: RevocationEvent, claims: Mapping[str, Any]) -> None:
    """Bind an independently verified revocation JWS to its durable ledger row."""
    if not isinstance(claims, Mapping):
        raise RevocationDeliveryError("revocation event verifier returned no claims mapping")
    expected_effective_at = int(event.effective_at.astimezone(UTC).timestamp())
    subject_digest = claims.get("subject_digest")
    if isinstance(subject_digest, str):
        subject_digest = subject_digest.removeprefix("sha256:")
    if (
        claims.get("tenant_id") != event.tenant_id
        or subject_digest != event.revoked_digest
        or claims.get("reason_code") != event.reason_code
        or claims.get("effective_at") != expected_effective_at
        or not isinstance(claims.get("iss"), str)
        or not claims.get("iss")
        or not isinstance(claims.get("jti"), str)
        or not claims.get("jti")
    ):
        raise RevocationDeliveryError("verified revocation claims do not match the durable event")


class RevocationPropagationWorker:
    """Explicitly invoked durable outbox coordinator.

    The host supplies network transports and an event verifier. PostgreSQL owns
    queue claims, leases, retries and dead-letter state; each consumer must apply
    revocations idempotently by (tenant_id,event_digest) before acknowledging.
    """

    def __init__(
        self,
        *,
        ledger: RevocationLedger,
        consumers: Mapping[str, RevocationConsumer],
        trusted_consumer_keys: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None,
        event_verifier: Callable[[RevocationEvent], Mapping[str, Any]],
        ack_max_age_seconds: int = 300,
        max_attempts: int = 12,
    ) -> None:
        if not consumers:
            raise ValueError("at least one revocation consumer is required")
        if not callable(event_verifier):
            raise TypeError("event_verifier callback is required")
        if isinstance(ack_max_age_seconds, bool) or not isinstance(ack_max_age_seconds, int) or ack_max_age_seconds < 1:
            raise ValueError("ack_max_age_seconds must be positive")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or not 1 <= max_attempts <= 100:
            raise ValueError("max_attempts must be between 1 and 100")
        for consumer_id, consumer in consumers.items():
            if not consumer_id or getattr(consumer, "consumer_id", None) != consumer_id:
                raise ValueError("consumer mapping key must match the adapter consumer_id")
        self._ledger = ledger
        self._consumers = dict(consumers)
        self._trusted_consumer_keys = dict(trusted_consumer_keys or {})
        self._event_verifier = event_verifier
        self._ack_max_age_seconds = ack_max_age_seconds
        self._max_attempts = max_attempts

    async def deliver_pending(
        self,
        *,
        tenant_id: str,
        limit_per_consumer: int = 100,
        lease_seconds: int = 60,
        worker_id: str | None = None,
    ) -> tuple[ConsumerDeliveryResult, ...]:
        """Claim due outbox rows, deliver in epoch order, and persist retry outcomes."""
        if not tenant_id:
            raise ValueError("tenant_id is required")
        if isinstance(limit_per_consumer, bool) or not isinstance(limit_per_consumer, int) or not 1 <= limit_per_consumer <= 1000:
            raise ValueError("limit_per_consumer must be between 1 and 1000")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 1 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 1 and 3600")
        current_worker = worker_id or uuid.uuid4().hex
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", current_worker):
            raise ValueError("worker_id must be a stable non-empty identifier")

        results: list[ConsumerDeliveryResult] = []
        for consumer_id, consumer in sorted(self._consumers.items()):
            keys = self._trusted_consumer_keys.get(consumer_id)
            if keys is None:
                # Resolve trusted keys before leasing work so a configuration
                # error cannot strand an otherwise deliverable row in-flight.
                keys = await self._ledger.get_active_revocation_consumer_keys(
                    tenant_id=tenant_id, consumer_id=consumer_id
                )
            acknowledged = 0
            retried = 0
            dead_lettered = 0
            attempted = 0
            # Claim only the next epoch. Complete it before claiming the next so
            # a failed event never leaves later epochs leased or delivered out of order.
            while attempted < limit_per_consumer:
                claims = await self._ledger.claim_revocation_deliveries(
                    tenant_id=tenant_id,
                    consumer_id=consumer_id,
                    worker_id=current_worker,
                    batch_size=1,
                    lease_seconds=lease_seconds,
                )
                if not claims:
                    break
                claim = claims[0]
                attempted += 1
                try:
                    event = claim.event
                    if event.tenant_id != tenant_id:
                        raise RevocationDeliveryError("ledger returned a cross-tenant revocation event")
                    claims_payload = self._event_verifier(event)
                    assert_revocation_event_claims(event, claims_payload)
                    signed_ack = await consumer.deliver_revocation(event)
                    verify_revocation_ack_jws(
                        signed_ack,
                        trusted_consumer_keys=keys,
                        expected_tenant_id=tenant_id,
                        expected_consumer_id=consumer_id,
                        expected_event_digest=event.event_digest,
                        expected_consumer_epoch=event.epoch,
                        max_age_seconds=self._ack_max_age_seconds,
                    )
                    ack_digest = hashlib.sha256(signed_ack.encode("ascii", errors="strict")).hexdigest()
                    await self._ledger.complete_revocation_delivery(
                        claim=claim, ack_digest=ack_digest, signed_ack=signed_ack
                    )
                    acknowledged += 1
                except Exception as exc:  # noqa: BLE001 - transport and verifier failures are retryable
                    # Never persist untrusted exception text. Keep only a normalized
                    # code and a digest for later operator correlation.
                    code = re.sub(r"[^a-z0-9_]+", "_", type(exc).__name__.lower()).strip("_")[:64]
                    code = code if code and code[0].isalpha() else "delivery_error"
                    error_digest = hashlib.sha256(
                        f"{type(exc).__name__}:{str(exc)[:2048]}".encode("utf-8", errors="replace")
                    ).hexdigest()
                    exponent = min(max(claim.attempt_count - 1, 0), 16)
                    delay = min(86400, (2**exponent) + secrets.randbelow(7))
                    outcome = await self._ledger.fail_revocation_delivery(
                        claim=claim,
                        error_code=code,
                        error_digest=error_digest,
                        retry_after_seconds=max(1, delay),
                        max_attempts=self._max_attempts,
                    )
                    if outcome == "dead_letter":
                        dead_lettered += 1
                    else:
                        retried += 1
                    break

            status = await self._ledger.get_revocation_freshness(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            results.append(ConsumerDeliveryResult(
                tenant_id=tenant_id,
                consumer_id=consumer_id,
                attempted=attempted,
                acknowledged=acknowledged,
                retried=retried,
                dead_lettered=dead_lettered,
                current_epoch=status.current_epoch,
                acknowledged_epoch=status.acknowledged_epoch,
                is_fresh=(status.history_integrity_ok and status.current_epoch == status.acknowledged_epoch),
            ))
        return tuple(results)


@dataclass(frozen=True)
class RevocationWorkerTenantResult:
    """Sanitized one-cycle outcome for a tenant's revocation worker."""

    tenant_id: str
    consumer_results: tuple[ConsumerDeliveryResult, ...] | None
    error_code: str | None
    error_digest: str | None
    checked_at: datetime

    @property
    def attempted(self) -> int:
        return sum(item.attempted for item in self.consumer_results or ())

    @property
    def acknowledged(self) -> int:
        return sum(item.acknowledged for item in self.consumer_results or ())

    @property
    def retried(self) -> int:
        return sum(item.retried for item in self.consumer_results or ())

    @property
    def dead_lettered(self) -> int:
        return sum(item.dead_lettered for item in self.consumer_results or ())

    @property
    def all_consumers_fresh(self) -> bool:
        return bool(self.consumer_results) and all(item.is_fresh for item in self.consumer_results)


class RevocationWorkerService:
    """Supervised async poller for one or more tenant-scoped delivery workers.

    This is a host-process runtime primitive, not a detached background task.
    The application owns the asyncio task, its shutdown event, ledger pool
    lifecycle, transport adapters, and cycle observer. Top-level tenant failures
    are isolated so one database/transport outage does not stop other tenants.
    """

    def __init__(
        self,
        *,
        tenant_workers: Mapping[str, RevocationPropagationWorker],
        worker_id: str | None = None,
        batch_size_per_consumer: int = 100,
        lease_seconds: int = 60,
        max_concurrent_tenants: int = 8,
        poll_interval_seconds: float = 1.0,
        idle_poll_interval_seconds: float = 10.0,
    ) -> None:
        if not tenant_workers:
            raise ValueError("at least one tenant worker is required")
        if any(not tenant_id for tenant_id in tenant_workers):
            raise ValueError("tenant worker mapping contains an empty tenant ID")
        if any(not callable(getattr(worker, "deliver_pending", None)) for worker in tenant_workers.values()):
            raise TypeError("every tenant worker must expose deliver_pending")
        if isinstance(batch_size_per_consumer, bool) or not isinstance(batch_size_per_consumer, int) or not 1 <= batch_size_per_consumer <= 1000:
            raise ValueError("batch_size_per_consumer must be between 1 and 1000")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 1 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 1 and 3600")
        if isinstance(max_concurrent_tenants, bool) or not isinstance(max_concurrent_tenants, int) or not 1 <= max_concurrent_tenants <= 256:
            raise ValueError("max_concurrent_tenants must be between 1 and 256")
        if not 0.05 <= poll_interval_seconds <= 3600:
            raise ValueError("poll_interval_seconds must be between 0.05 and 3600")
        if not 0.1 <= idle_poll_interval_seconds <= 3600:
            raise ValueError("idle_poll_interval_seconds must be between 0.1 and 3600")
        identifier = worker_id or uuid.uuid4().hex
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", identifier):
            raise ValueError("worker_id must be a stable identifier of 1..128 safe characters")
        self._tenant_workers = dict(tenant_workers)
        self.worker_id = identifier
        self._batch_size_per_consumer = batch_size_per_consumer
        self._lease_seconds = lease_seconds
        self._max_concurrent_tenants = max_concurrent_tenants
        self._poll_interval_seconds = float(poll_interval_seconds)
        self._idle_poll_interval_seconds = float(idle_poll_interval_seconds)

    async def run_once(self) -> tuple[RevocationWorkerTenantResult, ...]:
        """Run one bounded polling cycle, isolating failures by tenant."""
        semaphore = asyncio.Semaphore(self._max_concurrent_tenants)

        async def run_tenant(
            tenant_id: str, worker: RevocationPropagationWorker
        ) -> RevocationWorkerTenantResult:
            async with semaphore:
                try:
                    results = await worker.deliver_pending(
                        tenant_id=tenant_id,
                        limit_per_consumer=self._batch_size_per_consumer,
                        lease_seconds=self._lease_seconds,
                        worker_id=self.worker_id,
                    )
                    return RevocationWorkerTenantResult(
                        tenant_id=tenant_id,
                        consumer_results=tuple(results),
                        error_code=None,
                        error_digest=None,
                        checked_at=datetime.now(UTC),
                    )
                except Exception as exc:  # noqa: BLE001 - isolate top-level tenant failures
                    code = re.sub(r"[^a-z0-9_]+", "_", type(exc).__name__.lower()).strip("_")[:64]
                    code = code if code and code[0].isalpha() else "worker_error"
                    digest = hashlib.sha256(
                        f"{type(exc).__name__}:{str(exc)[:2048]}".encode("utf-8", errors="replace")
                    ).hexdigest()
                    return RevocationWorkerTenantResult(
                        tenant_id=tenant_id,
                        consumer_results=None,
                        error_code=code,
                        error_digest=digest,
                        checked_at=datetime.now(UTC),
                    )

        results = await asyncio.gather(*(
            run_tenant(tenant_id, worker)
            for tenant_id, worker in sorted(self._tenant_workers.items())
        ))
        return tuple(results)

    async def run_forever(
        self,
        *,
        stop_event: asyncio.Event,
        on_cycle: Callable[[tuple[RevocationWorkerTenantResult, ...]], Any] | None = None,
    ) -> None:
        """Poll until the host sets stop_event; cancellation is propagated cleanly.

        `on_cycle` may be a normal function or async callback. The host should use
        it to export metrics/logs and should close its PostgresLedger pools only
        after this coroutine has returned.
        """
        if not isinstance(stop_event, asyncio.Event):
            raise TypeError("stop_event must be an asyncio.Event")
        if on_cycle is not None and not callable(on_cycle):
            raise TypeError("on_cycle must be callable")
        while not stop_event.is_set():
            results = await self.run_once()
            if on_cycle is not None:
                observed = on_cycle(results)
                if inspect.isawaitable(observed):
                    await observed
            if stop_event.is_set():
                break
            has_work = any(result.attempted > 0 for result in results)
            delay = self._poll_interval_seconds if has_work else self._idle_poll_interval_seconds
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=delay)
            except TimeoutError:
                continue
