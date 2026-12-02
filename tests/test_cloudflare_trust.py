from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.canonical_json import canonicalize_json
from ada_ledger.cloudflare_trust import (
    CloudflareTrustCoordinator,
    CloudflareTrustProtocolError,
    CloudflareTrustReplayDetected,
    CloudflareTrustUnavailable,
    _service_request_signature,
)
from ada_ledger.revocation_delivery import (
    RevocationEvent,
    verify_revocation_ack_jws,
)


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class SignedResponseKey:
    def __init__(self, kid: str = "cf-coordinator-key-1") -> None:
        self.kid = kid
        self.private = Ed25519PrivateKey.generate()
        raw = self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.public_jwk = {
            "kty": "OKP", "crv": "Ed25519", "x": b64url(raw),
            "kid": kid, "alg": "EdDSA", "use": "sig",
        }

    def jws(self, typ: str, payload: dict) -> str:
        header = {"alg": "EdDSA", "kid": self.kid, "typ": typ}
        protected = b64url(canonicalize_json(header))
        encoded_payload = b64url(canonicalize_json(payload))
        signing_input = f"{protected}.{encoded_payload}".encode("ascii")
        return f"{protected}.{encoded_payload}.{b64url(self.private.sign(signing_input))}"


def make_event() -> RevocationEvent:
    now = datetime.now(UTC)
    return RevocationEvent(
        tenant_id="5ce1df49-e783-48ed-8fbb-d8d2113cf1ac",
        epoch=1,
        revoked_digest="a" * 64,
        reason_code="operator_action",
        effective_at=now - timedelta(seconds=1),
        event_digest="b" * 64,
        previous_epoch_digest=None,
        signed_event="signed-revocation-event-0001",
        created_at=now,
    )


class FakeTransport:
    def __init__(self, *, response_status: int, response_body: dict, hmac_key: bytes, check_auth: bool = True):
        self.response_status = response_status
        self.response_body = response_body
        self.hmac_key = hmac_key
        self.check_auth = check_auth
        self.calls = []

    async def __call__(self, method: str, url: str, headers: dict, body: bytes, timeout: float):
        self.calls.append((method, url, headers, body, timeout))
        if self.check_auth:
            timestamp = headers["x-adae-request-timestamp"]
            message = (
                f"{timestamp}\n{method}\n{urlsplit(url).path}\n"
                f"{hashlib.sha256(body).hexdigest()}"
            ).encode()
            expected = hmac.new(self.hmac_key, message, hashlib.sha256).hexdigest()
            assert hmac.compare_digest(headers["x-adae-request-signature"], expected)
        return self.response_status, json.dumps(self.response_body).encode("utf-8")


@pytest.mark.asyncio
async def test_delivery_implements_existing_consumer_contract_and_signs_exact_request() -> None:
    signer = SignedResponseKey()
    event = make_event()
    key = b"h" * 32
    token = signer.jws("adae-revocation-ack+jws", {
        "profile": "adae-revocation-ack/1",
        "tenant_id": event.tenant_id,
        "consumer_id": "cf-tenant-coordinator",
        "event_digest": event.event_digest,
        "consumer_epoch": event.epoch,
        "issued_at": int(datetime.now(UTC).timestamp()),
        "jti": "acknowledgement-jti-00000001",
    })
    transport = FakeTransport(
        response_status=200,
        response_body={"applied_epoch": 1, "signed_ack": token},
        hmac_key=key,
    )
    coordinator = CloudflareTrustCoordinator(
        base_url="https://trust.example",
        consumer_id="cf-tenant-coordinator",
        key_id=signer.kid,
        hmac_key=key,
        trusted_public_jwk=signer.public_jwk,
        transport=transport,
        access_client_id="service-token-client-id",
        access_client_secret="service-token-client-secret",
    )
    ack = await coordinator.deliver_revocation(event)
    verified = verify_revocation_ack_jws(
        ack,
        trusted_consumer_keys={signer.kid: signer.public_jwk},
        expected_tenant_id=event.tenant_id,
        expected_consumer_id="cf-tenant-coordinator",
        expected_event_digest=event.event_digest,
        expected_consumer_epoch=event.epoch,
    )
    assert verified.consumer_epoch == 1
    method, url, headers, body, _timeout = transport.calls[0]
    assert method == "POST"
    assert url.endswith(f"/internal/v1/tenants/{event.tenant_id}/revocations")
    assert headers["content-type"] == "application/json"
    assert headers["cf-access-client-id"] == "service-token-client-id"
    assert headers["cf-access-client-secret"] == "service-token-client-secret"
    document = json.loads(body)
    assert document["tenant_id"] == event.tenant_id
    assert document["event_digest"] == event.event_digest


@pytest.mark.asyncio
async def test_status_requires_fresh_exact_head_and_signed_tenant_consumer_binding() -> None:
    signer = SignedResponseKey()
    now = datetime.now(UTC)
    key = b"s" * 32
    token = signer.jws("adae-revocation-status+jws", {
        "profile": "adae-revocation-status/1",
        "tenant_id": "tenant-1",
        "consumer_id": "cf-tenant-coordinator",
        "current_epoch": 4,
        "latest_event_digest": "d" * 64,
        "chain_digest": "d" * 64,
        "issued_at": int(now.timestamp()),
        "expires_at": int(now.timestamp()) + 5,
        "jti": "status-jti-0000000000000001",
    })
    transport = FakeTransport(
        response_status=200,
        response_body={"signed_status": token},
        hmac_key=key,
    )
    coordinator = CloudflareTrustCoordinator(
        base_url="https://trust.example",
        consumer_id="cf-tenant-coordinator",
        key_id=signer.kid,
        hmac_key=key,
        trusted_public_jwk=signer.public_jwk,
        transport=transport,
        clock=lambda: now,
    )
    verified = await coordinator.get_verified_status(
        tenant_id="tenant-1", expected_epoch=4, expected_event_digest="d" * 64
    )
    assert verified.current_epoch == 4
    assert verified.latest_event_digest == "d" * 64

    with pytest.raises(CloudflareTrustProtocolError, match="canonical"):
        await coordinator.get_verified_status(
            tenant_id="tenant-1", expected_epoch=5, expected_event_digest="e" * 64
        )


@pytest.mark.asyncio
async def test_status_rejects_expired_and_unknown_signing_keys() -> None:
    signer = SignedResponseKey()
    now = datetime.now(UTC)
    key = b"k" * 32
    claims = {
        "profile": "adae-revocation-status/1",
        "tenant_id": "tenant-1",
        "consumer_id": "cf-tenant-coordinator",
        "current_epoch": 0,
        "latest_event_digest": None,
        "chain_digest": None,
        "issued_at": int((now - timedelta(seconds=20)).timestamp()),
        "expires_at": int((now - timedelta(seconds=15)).timestamp()),
        "jti": "expired-status-jti-00000001",
    }
    expired = signer.jws("adae-revocation-status+jws", claims)
    transport = FakeTransport(response_status=200, response_body={"signed_status": expired}, hmac_key=key)
    coordinator = CloudflareTrustCoordinator(
        base_url="https://trust.example", consumer_id="cf-tenant-coordinator",
        key_id=signer.kid, hmac_key=key, trusted_public_jwk=signer.public_jwk,
        transport=transport, clock=lambda: now,
    )
    with pytest.raises(CloudflareTrustProtocolError, match="expired"):
        await coordinator.get_verified_status(
            tenant_id="tenant-1", expected_epoch=0, expected_event_digest=None
        )

    unknown_signer = SignedResponseKey(kid=signer.kid)
    unknown_token = unknown_signer.jws("adae-revocation-status+jws", {
        **claims,
        "issued_at": int(now.timestamp()),
        "expires_at": int(now.timestamp()) + 5,
    })
    transport.response_body = {"signed_status": unknown_token}
    with pytest.raises(CloudflareTrustProtocolError, match="signature"):
        await coordinator.get_verified_status(
            tenant_id="tenant-1", expected_epoch=0, expected_event_digest=None
        )


@pytest.mark.asyncio
async def test_replay_claim_verifies_full_execution_identity_and_rejects_mismatches() -> None:
    signer = SignedResponseKey()
    now = datetime.now(UTC)
    key = b"r" * 32
    payload = {
        "profile": "adae-replay-claim/1",
        "tenant_id": "tenant-1",
        "action_jti": "a" * 64,
        "action_digest": "b" * 64,
        "delegation_digest": "e" * 64,
        "delegation_digests": ["f" * 64, "e" * 64],
        "attempt_id": "attempt-1",
        "principal_subject": "agent-a",
        "oauth_client_id": "client-1",
        "executor_id": "executor-1",
        "claim_id": "claim-1",
        "issued_at": int(now.timestamp()),
        "expires_at": int(now.timestamp()) + 5,
        "retention_until": int(now.timestamp()) + 3600,
        "jti": "replay-proof-jti-00000000001",
    }
    token = signer.jws("adae-replay-claim+jws", payload)
    transport = FakeTransport(response_status=200, response_body={"signed_claim": token, "claim_id": "claim-1"}, hmac_key=key)
    coordinator = CloudflareTrustCoordinator(
        base_url="https://trust.example", consumer_id="cf-tenant-coordinator",
        key_id=signer.kid, hmac_key=key, trusted_public_jwk=signer.public_jwk,
        transport=transport, clock=lambda: now,
    )
    claim = await coordinator.claim_execution(
        tenant_id="tenant-1", action_jti="a" * 64, action_digest="b" * 64,
        delegation_digest="e" * 64, delegation_digests=["f" * 64, "e" * 64],
        attempt_id="attempt-1", principal_subject="agent-a",
        oauth_client_id="client-1", executor_id="executor-1",
    )
    assert claim.claim_id == "claim-1"

    with pytest.raises(CloudflareTrustProtocolError, match="binding"):
        await coordinator.claim_execution(
            tenant_id="tenant-1", action_jti="a" * 64, action_digest="b" * 64,
            delegation_digest="e" * 64, delegation_digests=["f" * 64, "e" * 64],
            attempt_id="attempt-other", principal_subject="agent-a",
            oauth_client_id="client-1", executor_id="executor-1",
        )


@pytest.mark.asyncio
async def test_http_conflict_and_unavailable_fail_closed() -> None:
    key = b"c" * 32
    signer = SignedResponseKey()
    conflict_transport = FakeTransport(response_status=409, response_body={"error": "replay_claim_conflict"}, hmac_key=key)
    coordinator = CloudflareTrustCoordinator(
        base_url="https://trust.example", consumer_id="cf-tenant-coordinator",
        key_id=signer.kid, hmac_key=key, trusted_public_jwk=signer.public_jwk,
        transport=conflict_transport,
    )
    with pytest.raises(CloudflareTrustReplayDetected):
        await coordinator.claim_execution(
            tenant_id="tenant-1", action_jti="a" * 64, action_digest="b" * 64,
            delegation_digest="e" * 64, delegation_digests=["f" * 64, "e" * 64],
            attempt_id="attempt-1", principal_subject="agent-a",
            oauth_client_id="client-1", executor_id="executor-1",
        )

    unavailable = FakeTransport(response_status=503, response_body={"error": "coordinator_unavailable"}, hmac_key=key)
    coordinator.transport = unavailable
    with pytest.raises(CloudflareTrustUnavailable):
        await coordinator.claim_execution(
            tenant_id="tenant-1", action_jti="a" * 64, action_digest="b" * 64,
            delegation_digest="e" * 64, delegation_digests=["f" * 64, "e" * 64],
            attempt_id="attempt-1", principal_subject="agent-a",
            oauth_client_id="client-1", executor_id="executor-1",
        )


def test_shared_hmac_vector_matches_python_canonical_json_and_signature():
    from pathlib import Path

    vector = json.loads(
        (Path(__file__).parents[1] / "conformance" / "cloudflare_trust_v1.json").read_text()
    )
    secret = base64.b64decode(vector["secret_base64"], validate=True)
    body = canonicalize_json(vector["body"])
    assert body.decode("utf-8") == vector["canonical_body"]
    assert hashlib.sha256(body).hexdigest() == vector["body_sha256"]
    assert _service_request_signature(
        secret, vector["timestamp"], vector["method"], vector["path"], body
    ) == vector["signature_hex"]


def test_access_service_token_pair_must_be_configured_together():
    signer = SignedResponseKey()
    with pytest.raises(ValueError, match="must be configured together"):
        CloudflareTrustCoordinator(
            base_url="https://trust.example",
            consumer_id="cf-tenant-coordinator",
            key_id=signer.kid,
            hmac_key=b"x" * 32,
            trusted_public_jwk=signer.public_jwk,
            access_client_id="only-half-a-token-pair",
        )


@pytest.mark.asyncio
async def test_replay_claim_rejects_expired_signed_admission_proof():
    signer = SignedResponseKey()
    now = datetime.now(UTC)
    key = b"z" * 32
    token = signer.jws("adae-replay-claim+jws", {
        "profile": "adae-replay-claim/1",
        "tenant_id": "tenant-1",
        "action_jti": "a" * 64,
        "action_digest": "b" * 64,
        "delegation_digest": "e" * 64,
        "delegation_digests": ["f" * 64, "e" * 64],
        "attempt_id": "attempt-1",
        "principal_subject": "agent-a",
        "oauth_client_id": "client-1",
        "executor_id": "executor-1",
        "claim_id": "claim-1",
        "issued_at": int((now - timedelta(seconds=20)).timestamp()),
        "expires_at": int((now - timedelta(seconds=15)).timestamp()),
        "retention_until": int(now.timestamp()) + 3600,
        "jti": "expired-replay-proof-jti-0001",
    })
    transport = FakeTransport(
        response_status=200,
        response_body={"signed_claim": token, "claim_id": "claim-1"},
        hmac_key=key,
    )
    coordinator = CloudflareTrustCoordinator(
        base_url="https://trust.example", consumer_id="cf-tenant-coordinator",
        key_id=signer.kid, hmac_key=key, trusted_public_jwk=signer.public_jwk,
        transport=transport, clock=lambda: now,
    )
    with pytest.raises(CloudflareTrustProtocolError, match="stale, expired"):
        await coordinator.claim_execution(
            tenant_id="tenant-1", action_jti="a" * 64, action_digest="b" * 64,
            delegation_digest="e" * 64, delegation_digests=["f" * 64, "e" * 64],
            attempt_id="attempt-1", principal_subject="agent-a",
            oauth_client_id="client-1", executor_id="executor-1",
        )
