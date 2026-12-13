from __future__ import annotations

import asyncio
import copy
from dataclasses import replace
from datetime import UTC, datetime, timedelta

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


def _crypto_policy_test_peer(principal):
    from ada_ledger.attestation import Peer
    from ada_ledger.interop import SpiffeId, VerifiedSpiffeJwtSvid

    workload_id = "spiffe://demo.adae.local/ns/prod/sa/payment-agent"
    svid = VerifiedSpiffeJwtSvid(
        spiffe_id=SpiffeId("demo.adae.local", "/ns/prod/sa/payment-agent"),
        audience=("adae://execution-gateway",),
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        key_id="test-agent-workload-key",
        algorithm="EdDSA",
        jwt_id="test-agent-workload-svid",
        claims={"test_fixture": True},
        issuer_digest="a" * 64,
    )
    return Peer(
        spiffe_id=workload_id,
        connection_id="test-live-connection-01",
        svid=svid,
        audience="adae://execution-gateway",
        relay_policy={workload_id: (principal.subject,)},
        policy_id="test-relay-policy",
        policy_version="1",
        dependency_digests=("b" * 64,),
    )


def _crypto_policy_allow_grant(kwargs, *, overrides=None):
    from ada_ledger.canonical_json import sha256_json

    now_seconds = int(kwargs["now"].timestamp())
    action = kwargs["action"]
    grant = {
        "profile": "adae-crypto-execution-authorization/1",
        "decision": "allow",
        "policy_id": "test-crypto-policy",
        "policy_epoch": 7,
        "policy_digest": "sha256:" + "1" * 64,
        "tenant_id": kwargs["tenant_id"],
        "principal_subject": kwargs["principal_subject"],
        "oauth_client_id": kwargs["oauth_client_id"],
        "action_jti": kwargs["action_jti"],
        "action_digest": kwargs["action_digest"],
        "executor_spiffe_id": kwargs["executor_spiffe_id"],
        "target_workload_spiffe_id": kwargs["target_workload_spiffe_id"],
        "action_name": action["action"],
        "audience": action["audience"],
        "resource_digest": sha256_json({"resource": action["resource"]}),
        "parameters_digest": sha256_json(dict(kwargs["parameters"])),
        "runtime_evidence_digest": "sha256:" + "2" * 64,
        "observed_at": now_seconds,
        "expires_at": now_seconds + 20,
    }
    if overrides:
        overrides = dict(overrides)
        long_lived_seconds = overrides.pop("expires_after_seconds", None)
        if long_lived_seconds is not None:
            grant["expires_at"] = now_seconds + long_lived_seconds
        grant.update(overrides)
    grant["authorization_digest"] = "sha256:" + sha256_json(grant)
    return grant


def _install_required_crypto_policy_gate(demo, gate):
    from ada_ledger.execution import ExecutionGateway

    previous = demo.gateway

    class TestHostAttestation:
        async def peer(self, principal):
            return _crypto_policy_test_peer(principal)

    demo.gateway = ExecutionGateway(
        ledger=demo.ledger,
        executor_svid=replace(previous.executor_svid, issuer_digest="c" * 64),
        executor_svid_audience=previous.executor_svid_audience,
        adapters=list(previous.adapters.values()),
        executor_svid_provider=previous.executor_svid_provider,
        attestation=TestHostAttestation(),
        clock=previous.clock,
        require_cross_layer_binding=previous.require_cross_layer_binding,
        replay_guard=previous.replay_guard,
        crypto_policy_gate=gate,
        require_crypto_policy=True,
    )


@pytest.mark.asyncio
async def test_crypto_policy_gate_allows_only_action_bound_fresh_grant_and_records_it():
    demo = EnterpriseDemo()

    class AllowCryptoPolicyGate:
        def __init__(self):
            self.calls = []

        async def authorize_execution(self, **kwargs):
            self.calls.append(kwargs)
            return _crypto_policy_allow_grant(kwargs)

    gate = AllowCryptoPolicyGate()
    _install_required_crypto_policy_gate(demo, gate)

    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "succeeded"
    assert demo.ledger.payment_executor.operation_count == 1
    assert len(gate.calls) == 1
    assert gate.calls[0]["tenant_id"] == demo.principal.tenant_id
    assert gate.calls[0]["executor_spiffe_id"] == demo.gateway.executor_id
    assert gate.calls[0]["target_workload_spiffe_id"] == "spiffe://demo.adae.local/ns/prod/sa/payment-agent"
    authorization = outcome["result"]["crypto_policy_authorization"]
    assert authorization["policy_epoch"] == 7
    assert authorization["policy_digest"] == "sha256:" + "1" * 64
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "succeeded"
    evidence = verify_execution_evidence_bundle(demo.ledger.export_bundle())
    assert evidence["valid"] is True


@pytest.mark.asyncio
async def test_crypto_policy_denial_fails_closed_before_downstream_adapter():
    demo = EnterpriseDemo()

    class DenyCryptoPolicyGate:
        async def authorize_execution(self, **kwargs):
            return _crypto_policy_allow_grant(kwargs, overrides={"decision": "deny"})

    _install_required_crypto_policy_gate(demo, DenyCryptoPolicyGate())

    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "failed"
    assert outcome["result"]["reason_code"] == "crypto_policy_denied"
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"


@pytest.mark.asyncio
async def test_crypto_policy_gate_exception_fails_closed_before_downstream_adapter():
    demo = EnterpriseDemo()

    class UnavailableCryptoPolicyGate:
        async def authorize_execution(self, **kwargs):
            raise TimeoutError("test-only crypto policy store unavailable")

    _install_required_crypto_policy_gate(demo, UnavailableCryptoPolicyGate())

    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "failed"
    assert outcome["result"]["reason_code"] == "crypto_policy_gate_unavailable"
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"


@pytest.mark.asyncio
async def test_crypto_policy_gate_cannot_authorize_dispatch_after_receipt_expiry():
    from ada_ledger.canonical_json import sha256_json

    demo = EnterpriseDemo()
    start = demo.gateway.clock()
    clock = [start]
    demo.gateway.clock = lambda: clock[0]

    # Rebuild the in-memory test receipt consistently with a two-second lifetime.
    context = demo.ledger.receipts[demo.payment_jti]["receipt_context"]
    action = context["action_record_json"]
    action.pop("action_digest")
    action["expires_at"] = int((start + timedelta(seconds=2)).timestamp())
    action_digest = sha256_json(action)
    action["action_digest"] = action_digest
    context["action_digest"] = action_digest
    verification = context["verification_json"]
    verification["bundle_digest"] = sha256_json(
        {"action_jti": demo.payment_jti, "action_digest": action_digest}
    )
    context["verification_digest"] = sha256_json(verification)

    class DelayedAllowGate:
        async def authorize_execution(self, **kwargs):
            grant = _crypto_policy_allow_grant(kwargs)
            # The grant remains fresh, but the action receipt expires during the await.
            clock[0] = start + timedelta(seconds=3)
            return grant

    _install_required_crypto_policy_gate(demo, DelayedAllowGate())
    demo.gateway.clock = lambda: clock[0]
    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "failed"
    assert outcome["result"]["reason_code"] == "execution_authority_revalidation_failed"
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"


@pytest.mark.asyncio
async def test_crypto_policy_gate_cannot_dispatch_after_executor_svid_expiry():
    demo = EnterpriseDemo()
    start = demo.gateway.clock()
    clock = [start]

    class DelayedAllowGate:
        async def authorize_execution(self, **kwargs):
            grant = _crypto_policy_allow_grant(kwargs)
            clock[0] = start + timedelta(seconds=3)
            return grant

    _install_required_crypto_policy_gate(demo, DelayedAllowGate())
    demo.gateway.clock = lambda: clock[0]
    demo.gateway.executor_svid = replace(
        demo.gateway.executor_svid,
        expires_at=start + timedelta(seconds=2),
    )
    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "failed"
    assert outcome["result"]["reason_code"] == "execution_authority_revalidation_failed"
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"


@pytest.mark.asyncio
async def test_crypto_policy_gate_cancellation_completes_claim_without_adapter_dispatch():
    demo = EnterpriseDemo()
    started = asyncio.Event()

    class WaitingGate:
        async def authorize_execution(self, **kwargs):
            started.set()
            await asyncio.Future()

    _install_required_crypto_policy_gate(demo, WaitingGate())
    execution = asyncio.create_task(demo.execute(demo.payment_jti))
    await asyncio.wait_for(started.wait(), timeout=2)
    execution.cancel()
    with pytest.raises(asyncio.CancelledError):
        await execution

    attempt = demo.ledger.attempts[demo.payment_jti]
    assert attempt["status"] == "failed"
    assert attempt["failure_code"] == "crypto_policy_gate_cancelled"
    assert demo.ledger.payment_executor.operation_count == 0


@pytest.mark.asyncio
async def test_crypto_policy_authorization_is_preserved_on_indeterminate_adapter_outcome(monkeypatch):
    demo = EnterpriseDemo()

    class AllowGate:
        async def authorize_execution(self, **kwargs):
            return _crypto_policy_allow_grant(kwargs)

    async def timeout(**kwargs):
        raise TimeoutError("downstream acknowledgement lost after dispatch")

    _install_required_crypto_policy_gate(demo, AllowGate())
    monkeypatch.setattr(demo.ledger.payment_executor, "execute", timeout)
    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "indeterminate"
    assert outcome["result"]["reason_code"] == "executor_outcome_unknown"
    assert outcome["result"]["crypto_policy_authorization"]["policy_epoch"] == 7
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "indeterminate"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    [
        ({"action_digest": "0" * 64}, "crypto_policy_authorization_invalid"),
        ({"executor_spiffe_id": "spiffe://attacker.invalid/ns/prod/sa/other"}, "crypto_policy_authorization_invalid"),
        ({"target_workload_spiffe_id": "spiffe://attacker.invalid/ns/prod/sa/other"}, "crypto_policy_authorization_invalid"),
        ({"observed_at": 1}, "crypto_policy_authorization_invalid"),
        ({"expires_at": 1}, "crypto_policy_authorization_invalid"),
        ({"expires_after_seconds": 600}, "crypto_policy_authorization_invalid"),
        ({"policy_epoch": True}, "crypto_policy_authorization_invalid"),
    ],
)
async def test_crypto_policy_gate_rejects_unbound_or_stale_grants(overrides, expected_reason):
    demo = EnterpriseDemo()

    class InvalidCryptoPolicyGate:
        async def authorize_execution(self, **kwargs):
            return _crypto_policy_allow_grant(kwargs, overrides=overrides)

    _install_required_crypto_policy_gate(demo, InvalidCryptoPolicyGate())

    outcome = await demo.execute(demo.payment_jti)

    assert outcome["status"] == "failed"
    assert outcome["result"]["reason_code"] == expected_reason
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"


def test_execution_gateway_cannot_be_configured_to_require_crypto_policy_without_gate():
    from ada_ledger.execution import ExecutionGateway

    demo = EnterpriseDemo()
    with pytest.raises(ValueError, match="requires a trusted crypto_policy_gate"):
        ExecutionGateway(
            ledger=demo.ledger,
            executor_svid=demo.gateway.executor_svid,
            executor_svid_audience=demo.gateway.executor_svid_audience,
            adapters=list(demo.gateway.adapters.values()),
            require_crypto_policy=True,
        )



@pytest.mark.asyncio
async def test_required_crypto_policy_gate_cannot_be_removed_after_gateway_construction():
    demo = EnterpriseDemo()

    class AllowCryptoPolicyGate:
        async def authorize_execution(self, **kwargs):
            return _crypto_policy_allow_grant(kwargs)

    _install_required_crypto_policy_gate(demo, AllowCryptoPolicyGate())
    demo.gateway.crypto_policy_gate = None

    with pytest.raises(ExecutionDenied, match="crypto_policy_gate_required"):
        await demo.execute(demo.payment_jti)
    assert demo.payment_jti not in demo.ledger.attempts
    assert demo.ledger.payment_executor.operation_count == 0



def test_crypto_policy_gate_requires_host_attestation_at_gateway_construction():
    from ada_ledger.execution import ExecutionGateway

    demo = EnterpriseDemo()

    class AllowCryptoPolicyGate:
        async def authorize_execution(self, **kwargs):
            return _crypto_policy_allow_grant(kwargs)

    with pytest.raises(ValueError, match="requires host attestation"):
        ExecutionGateway(
            ledger=demo.ledger,
            executor_svid=demo.gateway.executor_svid,
            executor_svid_audience=demo.gateway.executor_svid_audience,
            adapters=list(demo.gateway.adapters.values()),
            crypto_policy_gate=AllowCryptoPolicyGate(),
        )


@pytest.mark.asyncio
async def test_crypto_policy_gate_rechecks_grant_after_identity_revalidation_awaits():
    demo = EnterpriseDemo()
    start = demo.gateway.clock()
    clock = [start]
    demo.gateway.clock = lambda: clock[0]

    class ExpiringAllowGate:
        async def authorize_execution(self, **kwargs):
            return _crypto_policy_allow_grant(kwargs, overrides={"expires_after_seconds": 2})

    _install_required_crypto_policy_gate(demo, ExpiringAllowGate())
    original_peer = demo.gateway.attestation.peer
    peer_calls = []

    async def delayed_peer(principal):
        peer_calls.append(principal.subject)
        peer = await original_peer(principal)
        # The first peer read is the receipt check. Advance time on the second
        # peer read, which is the awaited dispatch-authority revalidation.
        if len(peer_calls) == 2:
            clock[0] = start + timedelta(seconds=3)
        return peer

    demo.gateway.attestation.peer = delayed_peer
    outcome = await demo.execute(demo.payment_jti)

    assert peer_calls == [demo.principal.subject, demo.principal.subject]
    assert clock[0] == start + timedelta(seconds=3)
    assert outcome["status"] == "failed"
    assert outcome["result"]["reason_code"] == "crypto_policy_authorization_invalid"
    assert demo.ledger.payment_executor.operation_count == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "failed"
