from __future__ import annotations

from datetime import UTC, datetime
from importlib.metadata import version

import pytest

from ada_ledger.delegation import DelegationChainError, verify_delegation_chain
from tools.aat_interop.run import (
    ARGUMENT_CASE_IDS,
    CASE_MAP,
    ROOT_ISSUER,
    SECOND_ISSUER,
    _adae_package_version,
    _apply,
    _base_chain,
    _evaluate_argument_case,
    _evaluate_issuer_binding,
    _evaluate_second_root_anchor,
    _evaluate_trust_anchors,
)

NOW = 1_704_067_500


def verify_scenario(name: str):
    state = _base_chain(NOW)
    chain, kwargs = _apply(name, state)
    return verify_delegation_chain(chain, **kwargs)


def test_same_holder_key_derivation_is_accepted_without_principal_cycle():
    state = _base_chain(NOW, length=2)
    chain, kwargs = _apply("same_holder_key", state)
    parent_key = chain[0]["payload"]["delegatee_signing_key"]
    child_key = chain[1]["payload"]["delegatee_signing_key"]
    assert child_key == parent_key
    assert chain[1]["payload"]["delegatee"] != chain[1]["payload"]["issuer"]
    assert verify_delegation_chain(chain, **kwargs) == ("adae-node-0", "adae-node-1")


@pytest.mark.parametrize(
    "scenario",
    [
        "forged_child_signer",
        "parent_digest_mismatch",
        "child_expiry_widen",
        "child_nbf_widen",
        "child_action_widen",
        "child_hops_raised",
        "invalid_root_signature",
    ],
)
def test_adversarial_shared_properties_are_denied(scenario: str):
    with pytest.raises(DelegationChainError):
        verify_scenario(scenario)


def test_current_adapter_scope_is_explicit_and_unique():
    assert len(CASE_MAP) == 49
    assert CASE_MAP["J.21.22"]["scenario"] == "issuer_bound_trust_anchors"
    assert CASE_MAP["J.12.b"]["scenario"] == "payload_only_parent_digest"
    assert "J.24.5" not in CASE_MAP
    assert len(CASE_MAP) == len(set(CASE_MAP))
    assert len(ARGUMENT_CASE_IDS) == 105
    assert not (set(CASE_MAP) & ARGUMENT_CASE_IDS)
    assert {"J.3", "J.15.1", "J.21.8", "J.21.10", "J.22.23", "J.26.12", "J.8.24", "J.9.4", "J.25.9"} <= ARGUMENT_CASE_IDS


def test_adapter_synthetic_time_is_utc_aware():
    state = _base_chain(NOW)
    chain, kwargs = _apply("valid_root", state)
    assert kwargs["now"] == datetime.fromtimestamp(NOW, UTC)
    assert verify_delegation_chain(chain, **kwargs) == ("adae-node-0",)


def test_argument_case_adapter_maps_signed_sidecars_and_invocation_arguments():
    vector = {
        "id": "TEST-ARGUMENT-CASE",
        "now": NOW,
        "tool": "invoice:create",
        "args": {"amount": 20, "currency": "USD"},
        "chain": [
            {"payload": {"authorization_details": [{
                "type": "attenuating_agent_token",
                "tools": {
                    "invoice:create": {
                        "amount": {"constraint_type": "range", "min": 1, "max": 100},
                        "currency": {"constraint_type": "exact", "value": "USD"},
                    }
                },
            }]}}
        ],
    }
    assert _evaluate_argument_case(vector, NOW) == ("PERMIT", None)
    vector["args"]["amount"] = 101
    observed, reason = _evaluate_argument_case(vector, NOW)
    assert observed == "DENY"
    assert "violates its signed constraint" in reason


def test_argument_case_adapter_verifies_child_attenuation_through_signed_sidecars():
    parent = {"invoice:create": {"amount": {"constraint_type": "range", "min": 0, "max": 100}}}
    child = {"invoice:create": {"amount": {"constraint_type": "range", "min": 10, "max": 90}}}
    vector = {
        "id": "TEST-ARGUMENT-ATTENUATION",
        "now": NOW,
        "tool": "invoice:create",
        "args": {"amount": 50},
        "chain": [
            {"payload": {"authorization_details": [{"type": "attenuating_agent_token", "tools": parent}]}},
            {"payload": {"authorization_details": [{"type": "attenuating_agent_token", "tools": child}]}},
        ],
    }
    assert _evaluate_argument_case(vector, NOW) == ("PERMIT", None)
    vector["chain"][1]["payload"]["authorization_details"][0]["tools"]["invoice:create"]["amount"] = {
        "constraint_type": "range", "min": -1, "max": 101
    }
    observed, reason = _evaluate_argument_case(vector, NOW)
    assert observed == "DENY"
    assert "does not attenuate parent" in reason


def test_argument_case_adapter_rejects_malformed_tools_using_actual_adae_verifier():
    vector = {
        "id": "TEST-MALFORMED-TOOLS",
        "now": NOW,
        "tool": "invoice:create",
        "args": {},
        "chain": [
            {"payload": {"authorization_details": [{
                "type": "attenuating_agent_token", "tools": []
            }]}}
        ],
    }
    observed, reason = _evaluate_argument_case(vector, NOW)
    assert observed == "DENY"
    assert "tools must be an object" in reason


def test_terminal_parent_rejects_a_child_that_raises_its_depth_ceiling():
    with pytest.raises(DelegationChainError, match="child increases parent hop ceiling"):
        verify_scenario("terminal_parent")

def test_issuer_binding_rejects_a_root_with_the_other_issuers_key():
    verdict, reason = _evaluate_issuer_binding(NOW)
    assert verdict == "DENY"
    assert f"{ROOT_ISSUER}: root key is not trusted" in reason
    assert f"{SECOND_ISSUER}: root issuer does not match trusted root principal" in reason


def test_issuer_binding_accepts_a_root_bound_to_either_configured_anchor():
    primary = _base_chain(NOW)
    secondary = _base_chain(
        NOW, root_issuer=SECOND_ISSUER, root_signer_label="root-secondary",
        root_kid="root-secondary",
    )
    anchors = (
        (ROOT_ISSUER, primary["trust"]["root-primary"]),
        (SECOND_ISSUER, secondary["trust"]["root-secondary"]),
    )
    for state in (primary, secondary):
        assert _evaluate_trust_anchors(state["chain"], anchors, NOW) == ("PERMIT", None)



def test_second_trust_anchor_positive_control_uses_the_ordered_anchor_evaluator():
    assert _evaluate_second_root_anchor(NOW) == ("PERMIT", None)


def test_interop_report_uses_installed_project_version_metadata():
    assert _adae_package_version() == version("agent-delegation-attestation-ledger")
