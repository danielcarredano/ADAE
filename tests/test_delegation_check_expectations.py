# SPDX-License-Identifier: Apache-2.0
"""Draft per-check outcome expectations for the delegation-chain vectors.

These tests keep the additive expectations file consistent with the published
corpus. They also map the reference verifier's rejection reason to a named
check so the mapping rests on observed behavior rather than on titles alone.
"""
from __future__ import annotations

import json
from datetime import datetime
from importlib.resources import files
from pathlib import Path

import pytest

from ada_ledger.canonical_json import CanonicalizationError, parse_json_strict
from ada_ledger.conformance_reference import (
    InMemoryCeilingLedger,
    ReferenceDelegationTarget,
)
from ada_ledger.delegation import (
    DelegationChainError,
    UnenforceableConstraintError,
    verify_delegation_chain,
)
from adae_conformance.delegation_chain_v1 import build_delegation_chain_probes

ROOT = Path(__file__).resolve().parents[1]
EXPECTATIONS = json.loads(
    (ROOT / "src/adae_conformance/delegation_chain_v1_checks.json").read_text(encoding="utf-8")
)
CORPUS = json.loads(
    files("adae_conformance").joinpath("delegation_chain_v1.json").read_text(encoding="utf-8")
)
CHECKS = [check["name"] for check in EXPECTATIONS["checks"]]
OUTCOMES = set(EXPECTATIONS["outcomes"])

# Reference verifier reason prefix -> (check, outcome).
REASONS = [
    ("chain exceeds maximum configured depth", "chain_graph", "false"),
    ("envelope must contain exactly", "envelope_schema", "false"),
    ("delegation payload has missing or unknown fields", "envelope_schema", "false"),
    ("unsupported delegation version", "envelope_schema", "false"),
    ("public JWK must contain exactly", "envelope_schema", "false"),
    ("signing key must be an Ed25519", "envelope_schema", "false"),
    ("private key material is forbidden", "envelope_schema", "false"),
    ("public key requires a kid", "envelope_schema", "false"),
    ("invalid Ed25519 public key", "envelope_schema", "false"),
    ("actions contains duplicate values", "envelope_schema", "false"),
    ("audience contains duplicate values", "envelope_schema", "false"),
    ("resources contains duplicate values", "envelope_schema", "false"),
    ("root issuer does not match", "authority_path", "false"),
    ("root key is not trusted", "authority_path", "unproved"),
    ("child does not bind the exact preceding parent", "authority_path", "false"),
    ("child issuer is not the preceding delegatee", "authority_path", "false"),
    ("child signer is not the key delegated", "authority_path", "false"),
    ("delegation signature verification failed", "signature", "false"),
    ("delegation id is repeated", "chain_graph", "false"),
    ("repeated or self-delegating principal", "chain_graph", "false"),
    ("delegation is outside its validity interval", "validity_window", "false"),
    ("delegation does not authorize this hop", "request_coverage", "false"),
    ("child audience escalates", "scope_containment", "false"),
    ("child actions escalate", "scope_containment", "false"),
    ("child resources escalate", "scope_containment", "false"),
    ("child validity exceeds parent validity", "scope_containment", "false"),
    ("child increases parent", "scope_containment", "false"),
    ("child changes parent budget currency", "scope_containment", "false"),
    ("duplicate JSON property", "envelope_schema", "false"),
    ("call or spend ceiling cannot be enforced", "ceiling_enforcement", "unproved"),
]


def _classify(reason: str) -> tuple[str, str]:
    for prefix, check, outcome in REASONS:
        if reason.startswith(prefix):
            return check, outcome
    raise AssertionError(f"unmapped verifier reason: {reason}")


def _verify(request_input: dict, *, stateless: bool = False) -> str | None:
    """Run the reference verifier in ledger-backed mode unless told otherwise."""
    data = dict(request_input)
    data["now"] = datetime.fromisoformat(data["now"])
    try:
        chain = parse_json_strict(data.pop("chain_json")) if "chain_json" in data else data.pop("chain")
        verify_delegation_chain(chain, stateless=stateless, **data)
    except (CanonicalizationError, DelegationChainError) as exc:
        return str(exc)
    return None


def test_expectations_cover_every_corpus_vector_in_order():
    assert EXPECTATIONS["suite_id"] == CORPUS["suite_id"]
    assert [case["id"] for case in EXPECTATIONS["cases"]] == [case["id"] for case in CORPUS["cases"]]


def test_valid_matches_the_published_decision():
    decisions = {case["id"]: case["expected_decision"] for case in CORPUS["cases"]}
    for case in EXPECTATIONS["cases"]:
        assert case["valid"] is (decisions[case["id"]] == "accept"), case["id"]


def test_shape_of_each_expectation():
    for case in EXPECTATIONS["cases"] + EXPECTATIONS["proposed"]:
        if case["valid"]:
            assert case["checks"] == {name: "proved" for name in CHECKS}, case["id"]
            assert "first_blocking_check" not in case
        else:
            assert case["outcome"] in OUTCOMES - {"proved", "not_evaluated"}, case["id"]
            if case.get("status") != "proposed":
                assert case["first_blocking_check"] in CHECKS, case["id"]
            if case["outcome"] == "unproved":
                assert case.get("missing_input"), case["id"]
            if "checks" in case:
                assert set(case["checks"]) == set(CHECKS), case["id"]
                assert case["checks"][case["first_blocking_check"]] == case["outcome"], case["id"]
                others = [v for k, v in case["checks"].items() if k != case["first_blocking_check"]]
                assert set(others) <= {"proved", "not_evaluated"}, case["id"]


@pytest.mark.parametrize("probe", build_delegation_chain_probes(), ids=lambda probe: probe.case_id)
def test_reference_verifier_blocks_on_the_expected_check(probe):
    expected = {case["id"]: case for case in EXPECTATIONS["cases"]}[probe.case_id]
    reason = _verify(probe.request["input"])
    if expected["valid"]:
        assert reason is None
        return
    assert reason is not None
    assert _classify(reason) == (expected["first_blocking_check"], expected["outcome"])


def test_proposed_untrusted_signer_reads_as_unproved_authority_path():
    """DEL-P02 built locally. The corpus is unchanged."""
    probe = next(p for p in build_delegation_chain_probes() if p.case_id == "DEL-001")
    request_input = json.loads(json.dumps(probe.request["input"]))
    root = request_input["chain"][0]
    payload = dict(root["payload"])
    payload["issuer_key_id"] = "unknown-root-key"
    # The signature is irrelevant here: trust lookup happens before signature verification.
    request_input["chain"][0] = {"payload": payload, "signature": root["signature"]}
    proposed = {case["id"]: case for case in EXPECTATIONS["proposed"]}["DEL-P02"]
    assert _classify(_verify(request_input)) == (proposed["first_blocking_check"], proposed["outcome"])



@pytest.mark.parametrize("case_id", ["DEL-001", "DEL-002"])
def test_unenforceable_ceiling_is_the_only_gap_for_a_stateless_caller(case_id):
    """NEG-13. The chain verifies when a ledger charges the ceilings."""
    probe = next(p for p in build_delegation_chain_probes() if p.case_id == case_id)
    assert _verify(probe.request["input"]) is None
    reason = _verify(probe.request["input"], stateless=True)
    assert _classify(reason) == ("ceiling_enforcement", "unproved")


def test_stateless_caller_gets_unenforceable_constraint_for_del_001():
    probe = next(p for p in build_delegation_chain_probes() if p.case_id == "DEL-001")
    data = dict(probe.request["input"])
    data["now"] = datetime.fromisoformat(data["now"])
    chain = data.pop("chain")
    with pytest.raises(UnenforceableConstraintError):
        verify_delegation_chain(chain, stateless=True, **data)


@pytest.mark.parametrize("case_id", ["DEL-001", "DEL-002"])
def test_reference_target_accepts_controls_through_its_ledger(case_id):
    probe = next(p for p in build_delegation_chain_probes() if p.case_id == case_id)
    assert ReferenceDelegationTarget().evaluate(probe.request) == {"decision": "accept"}


def test_in_memory_ledger_refuses_a_charge_past_a_ceiling():
    probe = next(p for p in build_delegation_chain_probes() if p.case_id == "DEL-002")
    chain = probe.request["input"]["chain"]
    ledger = InMemoryCeilingLedger()
    smallest_calls = min(envelope["payload"]["max_calls"] for envelope in chain)
    for _ in range(smallest_calls):
        ledger.charge(chain)
    with pytest.raises(DelegationChainError, match="call ceiling exceeded"):
        ledger.charge(chain)
    fresh = InMemoryCeilingLedger()
    smallest_spend = min(envelope["payload"]["max_spend_minor"] for envelope in chain)
    with pytest.raises(DelegationChainError, match="spend ceiling exceeded"):
        fresh.charge(chain, spend_minor=smallest_spend + 1)
    fresh.charge(chain, spend_minor=smallest_spend)


def test_duplicate_member_is_the_only_fault_in_del_031():
    probe = next(p for p in build_delegation_chain_probes() if p.case_id == "DEL-031")
    request_input = dict(probe.request["input"])
    request_input["chain"] = json.loads(request_input.pop("chain_json"))
    assert _verify(request_input, stateless=False) is None
