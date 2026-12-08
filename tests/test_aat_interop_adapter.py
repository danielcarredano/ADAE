from __future__ import annotations

from datetime import UTC, datetime

import pytest

from ada_ledger.delegation import DelegationChainError, verify_delegation_chain
from tools.aat_interop.run import CASE_MAP, _apply, _base_chain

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
    assert len(CASE_MAP) == 48
    assert "J.21.22" not in CASE_MAP
    assert len(CASE_MAP) == len(set(CASE_MAP))


def test_adapter_synthetic_time_is_utc_aware():
    state = _base_chain(NOW)
    chain, kwargs = _apply("valid_root", state)
    assert kwargs["now"] == datetime.fromtimestamp(NOW, UTC)
    assert verify_delegation_chain(chain, **kwargs) == ("adae-node-0",)


def test_terminal_parent_rejects_a_child_that_raises_its_depth_ceiling():
    with pytest.raises(DelegationChainError, match="child increases parent hop ceiling"):
        verify_scenario("terminal_parent")
