# SPDX-License-Identifier: Apache-2.0
"""Draft runtime enforcement vectors RT-001 to RT-006.

The gateway is driven with a replay coordinator that is unavailable, that
rejects, or that grants. RT-004 to RT-006 add a retry while the first claim is
in flight, an adapter timeout, and a replay after success. The per-check
outcome is derived from the reason code the gateway records or from the
ledger's claim refusal. It is never derived from the injected fault.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from ada_ledger.cloudflare_trust import (
    CloudflareTrustReplayDetected,
    CloudflareTrustUnavailable,
)
from ada_ledger.demo import EnterpriseDemo
from ada_ledger.execution import EnforcementUnavailable
from ada_ledger.postgres import ReplayDetected

EXPECTATIONS = json.loads(
    (Path(__file__).resolve().parents[1] / "src" / "adae_conformance" / "runtime_enforcement_v0_checks.json").read_text()
)
CHECK_ORDER = [item["name"] for item in EXPECTATIONS["checks"]]
OUTCOMES = set(EXPECTATIONS["outcomes"])
CASES = {item["id"]: item for item in EXPECTATIONS["cases"]}

# Recorded reason code -> (first blocking check, outcome). Anything unmapped is a harness error.
REASON_MAP = {
    "replay": ("one_time_claim", "false"),
    "receipt_context_missing": ("receipt_verification", "unproved"),
    "receipt_verification_failed": ("receipt_verification", "false"),
    "replay_coordinator_unavailable": ("runtime_enforcement", "unproved"),
    "distributed_replay_claim_rejected": ("runtime_enforcement", "false"),
    "executor_outcome_unknown": ("effect", "unproved"),
}

# Claim refusal raised by the ledger -> the existing reason code it carries.
RAISED_MAP = {
    ReplayDetected: "replay",
}


class _Unavailable:
    def __init__(self, exc: Exception):
        self.exc = exc

    async def claim_execution(self, **kwargs):
        raise self.exc


class _Rejecting:
    async def claim_execution(self, **kwargs):
        raise CloudflareTrustReplayDetected("test-only conflict")


class _Granting:
    async def claim_execution(self, **kwargs):
        return {"claim_id": "test-claim"}


def _reading(reason, operations: int) -> dict:
    if reason not in REASON_MAP:
        raise AssertionError(f"harness error: no recorded outcome mapping for {reason!r}")
    blocking, result = REASON_MAP[reason]
    index = CHECK_ORDER.index(blocking)
    checks = {}
    for position, name in enumerate(CHECK_ORDER):
        checks[name] = "proved" if position < index else result if position == index else "not_evaluated"
    # An unproved effect means the gateway cannot know whether it happened.
    # The simulator's count is ground truth the gateway does not have.
    executed = None if (blocking, result) == ("effect", "unproved") else operations > 0
    return {
        "valid": False,
        "executed": executed,
        "reason_code": reason,
        "first_blocking_check": blocking,
        "outcome": result,
        "checks": checks,
    }


def _derive(outcome, operations: int) -> dict:
    """Build the per-check record from what the gateway recorded."""
    if outcome.status == "succeeded":
        if operations != 1:
            raise AssertionError("harness error: success recorded without exactly one effect")
        checks = {name: "proved" for name in CHECK_ORDER}
        return {"valid": True, "executed": True, "reason_code": None, "checks": checks}
    return _reading(outcome.result.get("reason_code"), operations)


def _derive_raised(exc: BaseException, operations: int) -> dict:
    """Build the per-check record from a claim the ledger refused."""
    reason = next((code for kind, code in RAISED_MAP.items() if isinstance(exc, kind)), None)
    return _reading(reason, operations)


def _execute(demo):
    return demo.gateway.execute(
        principal=demo.principal,
        action_jti=demo.payment_jti,
        action_digest=demo.ledger.receipts[demo.payment_jti]["receipt_context"]["action_digest"],
    )


async def _run(guard, demo=None):
    demo = demo or EnterpriseDemo()
    demo.gateway.replay_guard = guard
    outcome = await _execute(demo)
    operations = demo.ledger.payment_executor.operation_count
    recorded = demo.ledger.attempts[demo.payment_jti]["status"]
    return outcome, operations, recorded


async def _retry(demo):
    """Present the same receipt again. Return the reading and the effects it added."""
    before = demo.ledger.payment_executor.operation_count
    with pytest.raises(Exception) as raised:
        await _execute(demo)
    added = demo.ledger.payment_executor.operation_count - before
    return _derive_raised(raised.value, added), added


def _assert_reading(derived: dict, case: dict) -> None:
    keys = ("valid", "executed", "reason_code", "checks")
    if not case["valid"]:
        keys += ("first_blocking_check", "outcome")
    for key in keys:
        assert derived[key] == case[key], key


def test_expectations_file_is_well_formed():
    assert EXPECTATIONS["status"] == "draft"
    for case in CASES.values():
        assert set(case["checks"]) == set(CHECK_ORDER)
        assert set(case["checks"].values()) <= OUTCOMES
        assert case["valid"] is all(v == "proved" for v in case["checks"].values())
        if not case["valid"]:
            assert case["checks"][case["first_blocking_check"]] == case["outcome"]
            others = [v for k, v in case["checks"].items() if k != case["first_blocking_check"]]
            assert set(others) <= {"proved", "not_evaluated"}
            if (case["first_blocking_check"], case["outcome"]) == ("effect", "unproved"):
                assert case["executed"] is None
            else:
                assert case["executed"] is False
            if case["outcome"] == "unproved":
                assert case.get("missing_input")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc",
    [
        CloudflareTrustUnavailable("test-only outage"),
        EnforcementUnavailable("test-only outage"),
        ConnectionError("test-only outage"),
        TimeoutError("test-only outage"),
    ],
    ids=["coordinator-unavailable", "enforcement-unavailable", "connection-error", "timeout"],
)
async def test_rt_001_outage_reads_unproved_and_blocks(exc):
    outcome, operations, recorded = await _run(_Unavailable(exc))
    derived = _derive(outcome, operations)
    case = CASES["RT-001"]
    assert recorded == "failed"
    assert operations == 0
    for key in ("valid", "executed", "reason_code", "first_blocking_check", "outcome", "checks"):
        assert derived[key] == case[key]


@pytest.mark.asyncio
async def test_rt_002_rejection_reads_false_and_blocks():
    outcome, operations, recorded = await _run(_Rejecting())
    derived = _derive(outcome, operations)
    case = CASES["RT-002"]
    assert recorded == "failed"
    assert operations == 0
    for key in ("valid", "executed", "reason_code", "first_blocking_check", "outcome", "checks"):
        assert derived[key] == case[key]


@pytest.mark.asyncio
async def test_rt_003_grant_reads_all_proved_and_executes_once():
    outcome, operations, recorded = await _run(_Granting())
    derived = _derive(outcome, operations)
    case = CASES["RT-003"]
    assert recorded == "succeeded"
    assert operations == 1
    for key in ("valid", "executed", "reason_code", "checks"):
        assert derived[key] == case[key]


@pytest.mark.asyncio
async def test_rt_004_retry_while_in_flight_reads_replay_and_runs_once(monkeypatch):
    demo = EnterpriseDemo()
    executor = demo.ledger.payment_executor
    original = executor.execute
    entered, release = asyncio.Event(), asyncio.Event()

    async def held(**kwargs):
        entered.set()
        await release.wait()
        return await original(**kwargs)

    monkeypatch.setattr(executor, "execute", held)
    demo.gateway.replay_guard = _Granting()
    first = asyncio.create_task(_execute(demo))
    await asyncio.wait_for(entered.wait(), timeout=5)
    assert demo.ledger.attempts[demo.payment_jti]["status"] == "claimed"

    derived, added = await _retry(demo)
    case = CASES["RT-004"]
    assert added == 0
    assert demo.ledger.attempts[demo.payment_jti]["status"] == case["recorded_status"]
    _assert_reading(derived, case)

    release.set()
    outcome = await asyncio.wait_for(first, timeout=5)
    assert outcome.status == "succeeded"
    assert executor.operation_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("effect_happened", [False, True], ids=["before-effect", "after-effect"])
async def test_rt_005_adapter_timeout_reads_unproved_and_fails_closed(monkeypatch, effect_happened):
    demo = EnterpriseDemo()
    executor = demo.ledger.payment_executor
    original = executor.execute
    calls = []

    async def timeout(**kwargs):
        calls.append(kwargs["idempotency_key"])
        if effect_happened:
            await original(**kwargs)
        raise TimeoutError("test-only lost acknowledgement")

    monkeypatch.setattr(executor, "execute", timeout)
    outcome, operations, recorded = await _run(_Granting(), demo)
    case = CASES["RT-005"]
    assert recorded == case["recorded_status"]
    assert operations == (1 if effect_happened else 0)
    # Same reading either way. The gateway cannot see the simulator's count.
    _assert_reading(_derive(outcome, operations), case)

    retry, added = await _retry(demo)
    assert added == 0
    assert len(calls) == 1
    assert retry["reason_code"] == case["retry_reason_code"]
    assert demo.ledger.attempts[demo.payment_jti]["status"] == case["recorded_status"]


@pytest.mark.asyncio
async def test_rt_006_replay_after_success_reads_replay_and_does_not_run_again():
    demo = EnterpriseDemo()
    outcome, operations, _recorded = await _run(_Granting(), demo)
    assert outcome.status == "succeeded"
    assert operations == 1

    derived, added = await _retry(demo)
    case = CASES["RT-006"]
    assert added == 0
    assert demo.ledger.payment_executor.operation_count == 1
    assert demo.ledger.attempts[demo.payment_jti]["status"] == case["recorded_status"]
    _assert_reading(derived, case)


def test_rt_001_open_design_decision_is_documented():
    decisions = {item["id"]: item for item in EXPECTATIONS["open_design_decisions"]}
    assert "503" in decisions["RT-001"]["note"]
    assert CASES["RT-001"]["reason_code"] == "replay_coordinator_unavailable"


def test_unmapped_raised_refusal_is_a_harness_error_and_never_a_pass():
    with pytest.raises(AssertionError, match="harness error"):
        _derive_raised(RuntimeError("something new"), 0)


def test_unmapped_reason_code_is_a_harness_error_and_never_a_pass():
    class _Fake:
        def __init__(self) -> None:
            self.status = "failed"
            self.result = {"reason_code": "something_new"}

    with pytest.raises(AssertionError, match="harness error"):
        _derive(_Fake(), 0)
