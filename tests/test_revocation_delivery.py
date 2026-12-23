from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.revocation_delivery import (
    RevocationDeliveryClaim,
    RevocationDeliveryError,
    RevocationEvent,
    RevocationFreshnessError,
    RevocationFreshnessStatus,
    RevocationPropagationWorker,
    create_revocation_ack_jws,
    verify_revocation_ack_jws,
)


class Ed25519TestSigner:
    def __init__(self, key_id: str = "consumer-key-1") -> None:
        self.kid = key_id
        self.private_key = Ed25519PrivateKey.generate()

    def sign(self, message: bytes) -> bytes:
        return self.private_key.sign(message)

    def public_jwk(self) -> dict[str, str]:
        raw = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
            "kid": self.kid,
            "alg": "EdDSA",
            "use": "sig",
        }


def make_event(epoch: int, *, tenant_id: str = "tenant-1") -> RevocationEvent:
    return RevocationEvent(
        tenant_id=tenant_id,
        epoch=epoch,
        revoked_digest=f"{epoch:064x}",
        reason_code="operator_action",
        effective_at=datetime.now(UTC) - timedelta(seconds=1),
        event_digest=hashlib.sha256(f"event-{epoch}".encode()).hexdigest(),
        previous_epoch_digest=None if epoch == 1 else hashlib.sha256(f"event-{epoch - 1}".encode()).hexdigest(),
        signed_event=f"signed-revocation-event-{epoch:04d}",
        created_at=datetime.now(UTC),
    )


def test_ack_jws_binds_tenant_consumer_event_and_exact_epoch() -> None:
    signer = Ed25519TestSigner()
    event = make_event(3)
    now = datetime.now(UTC)
    token = create_revocation_ack_jws(
        signer=signer,
        key_id=signer.kid,
        tenant_id=event.tenant_id,
        consumer_id="consumer-a",
        event_digest=event.event_digest,
        consumer_epoch=event.epoch,
        issued_at=now,
        jti="acknowledgement-id-0001",
    )
    verified = verify_revocation_ack_jws(
        token,
        trusted_consumer_keys={signer.kid: signer.public_jwk()},
        expected_tenant_id=event.tenant_id,
        expected_consumer_id="consumer-a",
        expected_event_digest=event.event_digest,
        expected_consumer_epoch=event.epoch,
        now=now,
    )
    assert verified.consumer_epoch == 3
    assert verified.key_id == signer.kid

    with pytest.raises(RevocationDeliveryError, match="epoch mismatch"):
        verify_revocation_ack_jws(
            token,
            trusted_consumer_keys={signer.kid: signer.public_jwk()},
            expected_tenant_id=event.tenant_id,
            expected_consumer_id="consumer-a",
            expected_event_digest=event.event_digest,
            expected_consumer_epoch=4,
            now=now,
        )


def test_ack_jws_rejects_tampering_unknown_key_and_expired_receipt() -> None:
    signer = Ed25519TestSigner()
    event = make_event(1)
    now = datetime.now(UTC)
    token = create_revocation_ack_jws(
        signer=signer,
        key_id=signer.kid,
        tenant_id=event.tenant_id,
        consumer_id="consumer-a",
        event_digest=event.event_digest,
        consumer_epoch=event.epoch,
        issued_at=now - timedelta(seconds=500),
        jti="acknowledgement-id-0002",
    )
    parts = token.split(".")
    signature = bytearray(base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4)))
    signature[0] ^= 1
    encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    token = f"{parts[0]}.{parts[1]}.{encoded_signature}"
    with pytest.raises(RevocationDeliveryError, match="signature"):
        verify_revocation_ack_jws(
            token,
            trusted_consumer_keys={signer.kid: signer.public_jwk()},
            expected_tenant_id=event.tenant_id,
            expected_consumer_id="consumer-a",
            expected_event_digest=event.event_digest,
            expected_consumer_epoch=event.epoch,
            now=now,
        )

    good_token = create_revocation_ack_jws(
        signer=signer,
        key_id=signer.kid,
        tenant_id=event.tenant_id,
        consumer_id="consumer-a",
        event_digest=event.event_digest,
        consumer_epoch=event.epoch,
        issued_at=now - timedelta(seconds=500),
        jti="acknowledgement-id-0003",
    )
    with pytest.raises(RevocationDeliveryError, match="expired"):
        verify_revocation_ack_jws(
            good_token,
            trusted_consumer_keys={signer.kid: signer.public_jwk()},
            expected_tenant_id=event.tenant_id,
            expected_consumer_id="consumer-a",
            expected_event_digest=event.event_digest,
            expected_consumer_epoch=event.epoch,
            now=now,
            max_age_seconds=60,
        )
    with pytest.raises(RevocationDeliveryError, match="not trusted"):
        verify_revocation_ack_jws(
            good_token,
            trusted_consumer_keys={},
            expected_tenant_id=event.tenant_id,
            expected_consumer_id="consumer-a",
            expected_event_digest=event.event_digest,
            expected_consumer_epoch=event.epoch,
            now=now,
        )


def test_freshness_gate_fails_closed_for_gap_broken_history_and_old_cache() -> None:
    now = datetime.now(UTC)
    incomplete = RevocationFreshnessStatus(
        tenant_id="tenant-1", consumer_id="consumer-a", current_epoch=2,
        acknowledged_epoch=1, latest_event_digest="a" * 64, checked_at=now,
        history_integrity_ok=True, pending_epoch=2, last_ack_received_at=now,
    )
    with pytest.raises(RevocationFreshnessError, match="not fully applied"):
        incomplete.assert_fresh(now=now)

    broken = RevocationFreshnessStatus(
        tenant_id="tenant-1", consumer_id="consumer-a", current_epoch=2,
        acknowledged_epoch=2, latest_event_digest="a" * 64, checked_at=now,
        history_integrity_ok=False, pending_epoch=None, last_ack_received_at=now,
    )
    with pytest.raises(RevocationFreshnessError, match="history"):
        broken.assert_fresh(now=now)

    stale = RevocationFreshnessStatus(
        tenant_id="tenant-1", consumer_id="consumer-a", current_epoch=1,
        acknowledged_epoch=1, latest_event_digest="b" * 64,
        checked_at=now - timedelta(seconds=10), history_integrity_ok=True,
        pending_epoch=None, last_ack_received_at=now,
    )
    with pytest.raises(RevocationFreshnessError, match="cache age"):
        stale.assert_fresh(max_cache_age_seconds=5, now=now)


def test_empty_revocation_history_is_fresh_only_with_a_recent_database_check() -> None:
    now = datetime.now(UTC)
    empty = RevocationFreshnessStatus(
        tenant_id="tenant-1", consumer_id="consumer-a", current_epoch=0,
        acknowledged_epoch=0, latest_event_digest=None, checked_at=now,
        history_integrity_ok=True, pending_epoch=None, last_ack_received_at=None,
    )
    empty.assert_fresh(max_cache_age_seconds=1, now=now)
    # Freshness is the half-open interval [0, max). A zero maximum admits no age.
    with pytest.raises(RevocationFreshnessError, match="cache age"):
        empty.assert_fresh(max_cache_age_seconds=0, now=now)


class FakeConsumer:
    def __init__(self, signer: Ed25519TestSigner, consumer_id: str = "consumer-a") -> None:
        self.signer = signer
        self.consumer_id = consumer_id
        self.applied: list[str] = []

    async def deliver_revocation(self, event: RevocationEvent) -> str:
        if event.event_digest not in self.applied:
            self.applied.append(event.event_digest)
        return create_revocation_ack_jws(
            signer=self.signer,
            key_id=self.signer.kid,
            tenant_id=event.tenant_id,
            consumer_id=self.consumer_id,
            event_digest=event.event_digest,
            consumer_epoch=event.epoch,
            jti=f"acknowledgement-{event.epoch:04d}-id",
        )


@dataclass
class FakeLedger:
    events: list[RevocationEvent]
    acknowledgements: list[tuple[str, int]] = field(default_factory=list)
    failures: list[tuple[str, str, int]] = field(default_factory=list)

    async def claim_revocation_deliveries(
        self, *, tenant_id: str, consumer_id: str, worker_id: str,
        batch_size: int = 50, lease_seconds: int = 60,
    ):
        acked = {digest for digest, _ in self.acknowledgements}
        claims = []
        for event in self.events:
            if event.tenant_id == tenant_id and event.event_digest not in acked:
                claims.append(RevocationDeliveryClaim(
                    delivery_id=f"delivery-{event.epoch}", consumer_id=consumer_id,
                    worker_id=worker_id, event=event, attempt_count=1,
                    lease_until=datetime.now(UTC) + timedelta(seconds=lease_seconds),
                ))
            if len(claims) >= batch_size:
                break
        return claims

    async def get_active_revocation_consumer_keys(self, *, tenant_id: str, consumer_id: str):
        raise AssertionError("the worker should use the explicitly supplied trusted key mapping")

    async def complete_revocation_delivery(self, *, claim, ack_digest: str, signed_ack: str):
        self.acknowledgements.append((claim.event.event_digest, claim.event.epoch))
        return f"ack-{claim.event.epoch}"

    async def fail_revocation_delivery(
        self, *, claim, error_code: str, error_digest: str,
        retry_after_seconds: int, max_attempts: int = 12,
    ) -> str:
        state = "dead_letter" if claim.attempt_count >= max_attempts else "pending"
        self.failures.append((error_code, error_digest, retry_after_seconds))
        return state

    async def get_revocation_delivery_health(self, *, tenant_id: str, consumer_id: str | None = None):
        raise AssertionError("queue health is exercised by the PostgreSQL integration suite")

    async def get_revocation_freshness(self, *, tenant_id: str, consumer_id: str):
        acked = {epoch for _, epoch in self.acknowledgements}
        current = max((e.epoch for e in self.events), default=0)
        acknowledged = 0
        for epoch in range(1, current + 1):
            if epoch not in acked:
                break
            acknowledged = epoch
        latest = max(self.events, key=lambda e: e.epoch) if self.events else None
        now = datetime.now(UTC)
        return RevocationFreshnessStatus(
            tenant_id=tenant_id, consumer_id=consumer_id, current_epoch=current,
            acknowledged_epoch=acknowledged,
            latest_event_digest=None if latest is None else latest.event_digest,
            checked_at=now, history_integrity_ok=True,
            pending_epoch=None if acknowledged == current else acknowledged + 1,
            last_ack_received_at=now if acknowledged else None,
        )


@pytest.mark.asyncio
async def test_worker_delivers_in_order_verifies_ack_and_persists_watermark() -> None:
    signer = Ed25519TestSigner()
    consumer = FakeConsumer(signer)
    ledger = FakeLedger([make_event(1), make_event(2)])

    def verify_event(event: RevocationEvent) -> dict[str, Any]:
        return {
            "tenant_id": event.tenant_id,
            "subject_digest": f"sha256:{event.revoked_digest}",
            "reason_code": event.reason_code,
            "effective_at": int(event.effective_at.timestamp()),
            "iss": "urn:authority:revocation",
            "jti": f"revocation-id-{event.epoch}",
        }

    worker = RevocationPropagationWorker(
        ledger=ledger,
        consumers={consumer.consumer_id: consumer},
        trusted_consumer_keys={consumer.consumer_id: {signer.kid: signer.public_jwk()}},
        event_verifier=verify_event,
    )
    result = await worker.deliver_pending(tenant_id="tenant-1")
    assert len(result) == 1
    assert result[0].attempted == 2
    assert result[0].acknowledged == 2
    assert result[0].retried == 0
    assert result[0].dead_lettered == 0
    assert result[0].is_fresh is True
    assert [epoch for _, epoch in ledger.acknowledgements] == [1, 2]


@pytest.mark.asyncio
async def test_worker_does_not_deliver_when_event_claims_do_not_match_durable_row() -> None:
    signer = Ed25519TestSigner()
    consumer = FakeConsumer(signer)
    ledger = FakeLedger([make_event(1)])
    worker = RevocationPropagationWorker(
        ledger=ledger,
        consumers={consumer.consumer_id: consumer},
        trusted_consumer_keys={consumer.consumer_id: {signer.kid: signer.public_jwk()}},
        event_verifier=lambda _event: {
            "tenant_id": "different-tenant", "subject_digest": "sha256:" + "f" * 64,
            "reason_code": "operator_action", "effective_at": int(datetime.now(UTC).timestamp()),
            "iss": "urn:authority:revocation", "jti": "revocation-id-0001",
        },
    )
    result = await worker.deliver_pending(tenant_id="tenant-1")
    assert result[0].retried == 1
    assert result[0].acknowledged == 0
    assert consumer.applied == []
    assert ledger.acknowledgements == []
    assert ledger.failures[0][0] == "revocationdeliveryerror"


class FailingConsumer:
    consumer_id = "consumer-a"

    async def deliver_revocation(self, event: RevocationEvent) -> str:
        raise OSError("temporary transport outage for test")


@pytest.mark.asyncio
async def test_worker_schedules_retry_without_recording_raw_transport_error():
    signer = Ed25519TestSigner()
    event = make_event(1)
    ledger = FakeLedger([event])

    def verify_event(item: RevocationEvent) -> dict[str, Any]:
        return {
            "tenant_id": item.tenant_id,
            "subject_digest": f"sha256:{item.revoked_digest}",
            "reason_code": item.reason_code,
            "effective_at": int(item.effective_at.timestamp()),
            "iss": "urn:authority:revocation",
            "jti": "revocation-id-retry-test",
        }

    worker = RevocationPropagationWorker(
        ledger=ledger,
        consumers={"consumer-a": FailingConsumer()},
        trusted_consumer_keys={"consumer-a": {signer.kid: signer.public_jwk()}},
        event_verifier=verify_event,
        max_attempts=3,
    )
    result = await worker.deliver_pending(tenant_id="tenant-1", worker_id="retry-worker-1")
    assert result[0].attempted == 1
    assert result[0].acknowledged == 0
    assert result[0].retried == 1
    assert result[0].dead_lettered == 0
    assert result[0].is_fresh is False
    assert ledger.acknowledgements == []
    assert len(ledger.failures) == 1
    error_code, error_digest, retry_after = ledger.failures[0]
    assert error_code == "oserror"
    assert len(error_digest) == 64
    assert 1 <= retry_after <= 86400
    assert "temporary transport outage" not in error_digest
