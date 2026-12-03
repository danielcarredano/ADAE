from __future__ import annotations

import asyncio
import copy
from dataclasses import replace

import pytest

from ada_ledger.demo import EnterpriseDemo
from ada_ledger.evidence import (
    EvidenceVerificationError,
    verify_execution_evidence_bundle,
)
from ada_ledger.execution import ExecutionDenied
from ada_ledger.postgres import LedgerRejected, ReplayDetected


@pytest.mark.asyncio
async def test_payment_and_cloud_reference_executors_are_reached_only_after_receipt_claim():
    demo = EnterpriseDemo()

    payment = await demo.execute(demo.payment_jti)
    cloud = await demo.execute(demo.cloud_jti)

    assert payment["status"] == "succeeded"
    assert payment["result"]["simulated"] is True
    assert payment["result"]["processor"] == "ADAE in-memory payment simulator"
    assert payment["result"]["amount_minor"] == 1299
    assert cloud["status"] == "succeeded"
    assert cloud["result"]["simulated"] is True
    assert cloud["result"]["provider"] == "ADAE in-memory cloud simulator"
    assert cloud["result"]["resource_state"] == {"versioning": True, "encryption": "AES256"}
    assert demo.ledger.payment_executor.operation_count == 1
    assert demo.ledger.cloud_executor.operation_count == 1
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "succeeded"
    assert demo.ledger.attempts[demo.cloud_jti]["status"] == "succeeded"


@pytest.mark.asyncio
async def test_one_time_claim_prevents_concurrent_replay_before_second_adapter_call():
    demo = EnterpriseDemo()

    outcomes = await asyncio.gather(
        demo.execute(demo.payment_jti),
        demo.execute(demo.payment_jti),
        return_exceptions=True,
    )

    assert sum(isinstance(item, dict) and item["status"] == "succeeded" for item in outcomes) == 1
    assert sum(isinstance(item, ReplayDetected) for item in outcomes) == 1
    assert demo.ledger.payment_executor.operation_count == 1
    assert len(demo.ledger.events[demo.payment_jti]) == 2


@pytest.mark.asyncio
async def test_revocation_blocks_agent_before_next_protected_operation():
    demo = EnterpriseDemo()
    await demo.execute(demo.payment_jti)
    await demo.execute(demo.cloud_jti)
    assert demo.ledger.payment_executor.operation_count == 1
    assert demo.ledger.cloud_executor.operation_count == 1

    revoke_event = demo.ledger.revoke()
    blocked = await demo.execute_after_revocation()

    assert revoke_event["event_type"] == "revocation_committed"
    assert blocked["status"] == "blocked"
    assert blocked["downstream_invoked"] is False
    assert blocked["reason"] == "delegation_revoked_before_execution"
    assert demo.after_revoke_jti not in demo.ledger.attempts
    assert demo.ledger.payment_executor.operation_count == 1
    assert demo.ledger.cloud_executor.operation_count == 1
    assert demo.ledger.state()["revoked"] is True


@pytest.mark.asyncio
async def test_receipt_context_tampering_fails_closed_before_executor_invocation():
    demo = EnterpriseDemo()
    context = demo.ledger.receipts[demo.payment_jti]["receipt_context"]
    context["parameters_json"]["beneficiary"] = "tampered-beneficiary"

    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "failed"
    assert outcome["result"]["reason_code"] == "receipt_verification_failed"
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"


@pytest.mark.asyncio
async def test_wrong_tenant_or_authenticated_subject_cannot_claim_receipt():
    demo = EnterpriseDemo()
    principal = replace(demo.principal, subject="agent:other-tenant")
    action = demo.ledger.receipts[demo.payment_jti]["receipt_context"]["action_record_json"]

    with pytest.raises(LedgerRejected):
        await demo.gateway.execute(
            principal=principal,
            action_jti=demo.payment_jti,
            action_digest=action["action_digest"],
        )
    assert demo.ledger.payment_executor.operation_count == 0


@pytest.mark.asyncio
async def test_already_revoked_chain_is_denied_before_a_claim_is_created():
    demo = EnterpriseDemo()
    demo.ledger.revoke()

    blocked = await demo.execute_after_revocation()

    assert blocked["status"] == "blocked"
    assert demo.after_revoke_jti not in demo.ledger.attempts
    assert demo.ledger.payment_executor.operation_count == 0


def test_independent_evidence_verifier_accepts_demo_bundle_and_detects_mutation():
    demo = EnterpriseDemo()
    asyncio.run(demo.execute(demo.payment_jti))
    demo.ledger.revoke()
    asyncio.run(demo.execute_after_revocation())
    bundle = demo.ledger.export_bundle()

    result = verify_execution_evidence_bundle(bundle)

    assert result["valid"] is True
    assert result["receipt_count"] == 3
    assert result["revocation_event_count"] == 1
    assert result["demonstration_event_count"] == 2

    tampered = copy.deepcopy(bundle)
    tampered["receipts"][0]["receipt_context"]["action_record_json"]["resource"] = "other"
    with pytest.raises(EvidenceVerificationError, match="bundle_digest_mismatch"):
        verify_execution_evidence_bundle(tampered)


def test_evidence_event_hash_verification_detects_a_rewritten_event():
    demo = EnterpriseDemo()
    asyncio.run(demo.execute(demo.payment_jti))
    bundle = demo.ledger.export_bundle()
    bundle["bundle_digest"] = None  # keep testing the underlying action evidence below
    bundle["receipts"][0]["events"][0]["event_json"]["executor_id"] = "spiffe://attacker.invalid"
    from ada_ledger.canonical_json import sha256_json

    material = dict(bundle)
    material.pop("bundle_digest", None)
    bundle["bundle_digest"] = sha256_json(material)
    with pytest.raises(EvidenceVerificationError, match="execution_event_canonicalization_mismatch"):
        verify_execution_evidence_bundle(bundle)


def test_independent_verifier_detects_changed_terminal_result_payload():
    demo = EnterpriseDemo()
    asyncio.run(demo.execute(demo.payment_jti))
    bundle = demo.ledger.export_bundle()
    bundle["receipts"][0]["attempt"]["result_json"]["amount_minor"] = 1
    from ada_ledger.canonical_json import sha256_json

    material = dict(bundle)
    material.pop("bundle_digest", None)
    bundle["bundle_digest"] = sha256_json(material)
    with pytest.raises(EvidenceVerificationError, match="execution_result_digest_or_terminal_event_mismatch"):
        verify_execution_evidence_bundle(bundle)


@pytest.mark.asyncio
async def test_execution_gateway_refreshes_workload_svid_before_claim_and_adapter_call():
    demo = EnterpriseDemo()

    class RotatingProvider:
        def __init__(self):
            self.calls = 0

        async def get_verified_svid(self):
            self.calls += 1
            return replace(demo.gateway.executor_svid, jwt_id=f"rotated-{self.calls}")

    provider = RotatingProvider()
    demo.gateway.executor_svid_provider = provider

    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "succeeded"
    assert provider.calls == 2
    assert demo.gateway.executor_svid.jwt_id == "rotated-2"


@pytest.mark.asyncio
async def test_execution_gateway_rejects_changed_spiiffe_identity_before_receipt_claim():
    demo = EnterpriseDemo()

    class ChangedIdentityProvider:
        async def get_verified_svid(self):
            return replace(
                demo.gateway.executor_svid,
                spiffe_id=replace(demo.gateway.executor_svid.spiffe_id, path="/ns/attacker/sa/gateway"),
            )

    demo.gateway.executor_svid_provider = ChangedIdentityProvider()
    with pytest.raises(ExecutionDenied, match="identity_changed"):
        await demo.execute(demo.payment_jti)
    assert demo.payment_jti not in demo.ledger.attempts
    assert demo.ledger.payment_executor.operation_count == 0


@pytest.mark.asyncio
async def test_workload_identity_change_after_claim_fails_before_adapter_side_effect():
    demo = EnterpriseDemo()

    class IdentityChangesOnSecondCheck:
        def __init__(self):
            self.calls = 0

        async def get_verified_svid(self):
            self.calls += 1
            current = demo.gateway.executor_svid
            if self.calls == 1:
                return current
            return replace(
                current,
                spiffe_id=replace(current.spiffe_id, path="/ns/untrusted/sa/attacker"),
            )

    provider = IdentityChangesOnSecondCheck()
    demo.gateway.executor_svid_provider = provider
    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "failed"
    assert outcome["result"]["reason_code"] == "executor_identity_revalidation_failed"
    assert provider.calls == 2
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"


@pytest.mark.asyncio
async def test_execution_gateway_with_cross_layer_enforcement_fails_before_adapter_without_identity():
    demo = EnterpriseDemo()
    demo.gateway.require_cross_layer_binding = True
    outcome = await demo.execute(demo.payment_jti)
    assert outcome["status"] == "failed"
    assert outcome["result"]["reason_code"] == "receipt_verification_failed"
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"


@pytest.mark.asyncio
async def test_distributed_replay_guard_receives_exact_delegation_binding_before_adapter():
    demo = EnterpriseDemo()

    class RecordingReplayGuard:
        def __init__(self):
            self.calls = []

        async def claim_execution(self, **kwargs):
            self.calls.append(kwargs)
            return {"claim_id": "cloudflare-claim-test"}

    guard = RecordingReplayGuard()
    demo.gateway.replay_guard = guard

    result = await demo.execute(demo.payment_jti)

    action = demo.ledger.receipts[demo.payment_jti]["receipt_context"]["action_record_json"]
    assert result["status"] == "succeeded"
    assert demo.ledger.payment_executor.operation_count == 1
    assert len(guard.calls) == 1
    assert guard.calls[0]["tenant_id"] == demo.principal.tenant_id
    assert guard.calls[0]["action_jti"] == demo.payment_jti
    assert guard.calls[0]["action_digest"] == action["action_digest"]
    assert guard.calls[0]["delegation_digest"] == action["delegation_digest"]
    assert guard.calls[0]["delegation_digests"] == demo.ledger.receipts[demo.payment_jti]["receipt_context"]["delegation_digests"]
    assert guard.calls[0]["attempt_id"] == result["attempt_id"]
    assert guard.calls[0]["principal_subject"] == demo.principal.subject
    assert guard.calls[0]["oauth_client_id"] == demo.principal.client_id
    assert guard.calls[0]["executor_id"] == demo.gateway.executor_id


@pytest.mark.asyncio
async def test_distributed_replay_guard_unavailable_fails_closed_before_adapter():
    from ada_ledger.cloudflare_trust import CloudflareTrustUnavailable

    demo = EnterpriseDemo()

    class UnavailableReplayGuard:
        async def claim_execution(self, **kwargs):
            raise CloudflareTrustUnavailable("test-only unavailable")

    demo.gateway.replay_guard = UnavailableReplayGuard()
    outcome = await demo.gateway.execute(
        principal=demo.principal,
        action_jti=demo.payment_jti,
        action_digest=demo.ledger.receipts[demo.payment_jti]["receipt_context"]["action_digest"],
    )

    assert outcome.status == "failed"
    assert outcome.result["reason_code"] == "distributed_replay_claim_rejected"
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"


@pytest.mark.asyncio
async def test_distributed_replay_conflict_fails_closed_before_adapter():
    from ada_ledger.cloudflare_trust import CloudflareTrustReplayDetected

    demo = EnterpriseDemo()

    class ConflictingReplayGuard:
        async def claim_execution(self, **kwargs):
            raise CloudflareTrustReplayDetected("test-only conflict")

    demo.gateway.replay_guard = ConflictingReplayGuard()
    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "failed"
    assert outcome["result"]["reason_code"] == "distributed_replay_claim_rejected"
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"


def test_verified_witness_inclusion_authenticates_exact_export():
    from test_transparency import witnesses

    from ada_ledger.evidence import verify_witnessed_evidence
    from ada_ledger.transparency import create_witness_checkpoint

    bundle = EnterpriseDemo().ledger.export_bundle()
    signers, trusted = witnesses()
    checkpoint = create_witness_checkpoint(log_id="execution", records=[bundle], witness_signers=signers)
    policy = {"trusted_witness_keys": trusted, "min_quorum": 2, "expected_log_id": "execution"}
    package = {"profile": "adae-witnessed-evidence/1", "bundle": bundle, "checkpoint": checkpoint, "leaf_index": 0, "proof": []}
    assert verify_witnessed_evidence(package, **policy)["authenticated"]
    assert not verify_execution_evidence_bundle(bundle)["authenticated"]
    package["bundle"] = EnterpriseDemo().ledger.export_bundle()
    with pytest.raises(EvidenceVerificationError, match="not_in_witnessed"):
        verify_witnessed_evidence(package, **policy)


@pytest.mark.asyncio
async def test_delegation_deadline_enforced_before_side_effect():
    from datetime import UTC, datetime
    demo = EnterpriseDemo()
    action = demo.ledger.receipts[demo.payment_jti]["receipt_context"]["action_record_json"]
    deadline = datetime.fromtimestamp(action["expires_at"], UTC)
    from datetime import timedelta
    demo.gateway.executor_svid = replace(demo.gateway.executor_svid, expires_at=deadline + timedelta(days=1))
    demo.gateway.clock = lambda: deadline
    outcome = await demo.execute(demo.payment_jti)
    assert outcome["status"] == "failed"
    assert demo.ledger.payment_executor.operation_count == 0


@pytest.mark.asyncio
async def test_executor_timeout_after_call_is_indeterminate_and_blocks_replay(monkeypatch):
    demo = EnterpriseDemo()
    calls = []

    async def timeout(**kwargs):
        calls.append(kwargs["idempotency_key"])
        raise TimeoutError("missing downstream acknowledgement")

    monkeypatch.setattr(demo.ledger.payment_executor, "execute", timeout)
    assert (await demo.execute(demo.payment_jti))["status"] == "indeterminate"
    with pytest.raises(ReplayDetected):
        await demo.execute(demo.payment_jti)
    assert len(calls) == 1
