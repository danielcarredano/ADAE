# SPDX-License-Identifier: Apache-2.0
"""Draft runtime enforcement vectors RT-001 to RT-003.

The gateway is driven with a replay coordinator that is unavailable, that
rejects, or that grants. The per-check outcome is derived from the reason code
the gateway records. It is never derived from the injected fault.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from ada_ledger.cloudflare_trust import (
    CloudflareTrustReplayDetected,
    CloudflareTrustUnavailable,
)
from ada_ledger.demo import EnterpriseDemo
from ada_ledger.execution import EnforcementUnavailable

EXPECTATIONS = json.loads(
    (Path(__file__).resolve().parents[1] / "src" / "adae_conformance" / "runtime_enforcement_v0_checks.json").read_text()
)
CHECK_ORDER = [item["name"] for item in EXPECTATIONS["checks"]]
OUTCOMES = set(EXPECTATIONS["outcomes"])
CASES = {item["id"]: item for item in EXPECTATIONS["cases"]}

# Recorded reason code -> (first blocking check, outcome). Anything unmapped is a harness error.
REASON_MAP = {
    "receipt_context_missing": ("receipt_verification", "unproved"),
    "receipt_verification_failed": ("receipt_verification", "false"),
    "replay_coordinator_unavailable": ("runtime_enforcement", "unproved"),
    "distributed_replay_claim_rejected": ("runtime_enforcement", "false"),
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


def _derive(outcome, operations: int) -> dict:
    """Build the per-check record from what the gateway recorded."""
    reason = outcome.result.get("reason_code") if outcome.status != "succeeded" else None
    if outcome.status == "succeeded":
        if operations != 1:
            raise AssertionError("harness error: success recorded without exactly one effect")
        checks = {name: "proved" for name in CHECK_ORDER}
        return {"valid": True, "executed": True, "reason_code": None, "checks": checks}
    if reason not in REASON_MAP:
        raise AssertionError(f"harness error: no recorded outcome mapping for {reason!r}")
    blocking, result = REASON_MAP[reason]
    index = CHECK_ORDER.index(blocking)
    checks = {}
    for position, name in enumerate(CHECK_ORDER):
        checks[name] = "proved" if position < index else result if position == index else "not_evaluated"
    return {
        "valid": False,
        "executed": operations > 0,
        "reason_code": reason,
        "first_blocking_check": blocking,
        "outcome": result,
        "checks": checks,
    }


async def _run(guard):
    demo = EnterpriseDemo()
    demo.gateway.replay_guard = guard
    outcome = await demo.gateway.execute(
        principal=demo.principal,
        action_jti=demo.payment_jti,
        action_digest=demo.ledger.receipts[demo.payment_jti]["receipt_context"]["action_digest"],
    )
    operations = demo.ledger.payment_executor.operation_count
    recorded = demo.ledger.attempts[demo.payment_jti]["status"]
    return outcome, operations, recorded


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
            assert case["executed"] is False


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


def test_unmapped_reason_code_is_a_harness_error_and_never_a_pass():
    class _Fake:
        def __init__(self) -> None:
            self.status = "failed"
            self.result = {"reason_code": "something_new"}

    with pytest.raises(AssertionError, match="harness error"):
        _derive(_Fake(), 0)
