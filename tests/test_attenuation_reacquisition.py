"""Re-acquisition vectors: a hop takes back authority an earlier hop gave up.

Reported on cosai-oasis/ws4-secure-design-agentic-systems#410. A verifier
that compares each hop only with the root passed every attenuation vector.
These tests build that root-only verifier and show the new vectors catch it.
"""
from __future__ import annotations

import inspect
import textwrap
from datetime import UTC, datetime

import pytest

from ada_ledger import delegation
from conformance.vectors import attenuation_vectors

REACQUISITION = [v for v in attenuation_vectors() if "reacquisition" in v["id"]]


def _mutant_verifier(compare_with: str, name: str):
    """Return verify_delegation_chain with every parent limit check pointed at `compare_with`."""
    source = textwrap.dedent(inspect.getsource(delegation.verify_delegation_chain))
    block_start = source.index("        if parent is not None:\n            if not audience.issubset")
    block_end = source.index("        verified_ids.append")
    block = source[block_start:block_end]
    mutated = block.replace('parent["', 'compare_limits["')
    assert mutated != block
    mutated = ("        root_limits = payload if parent is None else root_limits\n"
               f"        compare_limits = {compare_with}\n" + mutated)
    source = source[:block_start] + mutated + source[block_end:]
    namespace = dict(vars(delegation))
    exec(compile(source, name, "exec"), namespace)  # noqa: S102 - test-only mutant
    return namespace["verify_delegation_chain"]


def _root_only_verifier():
    """Every hop is compared with the root."""
    return _mutant_verifier("root_limits", "<root-only verifier>")


def _skip_parent_at(position: int):
    """The hop at `position` is compared with the root. Every other hop is compared with its parent."""
    return _mutant_verifier(f"root_limits if index == {position} else parent", f"<skip parent at hop {position}>")


def _last_hop_only_verifier():
    """Only the last hop is compared with its parent. Every earlier hop is compared with the root."""
    return _mutant_verifier("parent if index == len(chain) - 1 else root_limits", "<last-hop-only verifier>")


def _run(verifier, vector) -> bool:
    data = vector["input"]
    try:
        verifier(
            data["chain"], trusted_root_keys=data["trusted_root_keys"],
            expected_root_issuer=data["expected_root_issuer"], expected_audience=data["audience"],
            required_action=data["action"], required_resource=data["resource"],
            now=datetime.fromtimestamp(vector["now"], UTC),
        )
    except delegation.DelegationChainError:
        return False
    return True


def test_there_is_a_reacquisition_vector_for_each_narrowable_limit():
    fields = {v["description"].split()[3] for v in REACQUISITION}
    assert len(REACQUISITION) == 2 * len(fields) + 1
    assert fields == {"actions", "resources", "audience", "max_calls", "max_spend_minor", "max_hops", "expires_at", "not_before"}


@pytest.mark.parametrize("vector", REACQUISITION, ids=lambda v: v["id"])
def test_reacquisition_is_rejected_by_the_reference_verifier(vector):
    assert vector["expect"] == {"valid": False, "reason_class": "attenuation"}
    assert _run(delegation.verify_delegation_chain, vector) is False


@pytest.mark.parametrize("vector", REACQUISITION, ids=lambda v: v["id"])
def test_a_root_only_verifier_accepts_each_reacquisition_vector(vector):
    # Each chain stays within the root, so only the parent comparison catches it.
    assert _run(_root_only_verifier(), vector) is True


def test_the_root_only_verifier_still_passes_every_older_attenuation_vector():
    # This is the gap the new vectors close.
    root_only = _root_only_verifier()
    older = [v for v in attenuation_vectors() if "reacquisition" not in v["id"]]
    assert older and all(_run(root_only, v) is v["expect"]["valid"] for v in older)


def test_delegation_chain_suite_has_an_action_reacquisition_case():
    from adae_conformance.delegation_chain_v1 import build_delegation_chain_probes

    probe = next(p for p in build_delegation_chain_probes() if p.case_id == "DEL-032")
    data = dict(probe.request["input"])
    data["now"] = datetime.fromisoformat(data["now"])
    chain = data.pop("chain")
    assert probe.expected == "reject"
    with pytest.raises(delegation.DelegationChainError, match="child actions escalate parent authority"):
        delegation.verify_delegation_chain(chain, **data)
    _root_only_verifier()(chain, **data)  # the root-only copy accepts it


INTERIOR = [v for v in REACQUISITION if v["id"].endswith("-interior")]


def test_each_reacquisition_case_also_sits_on_an_interior_hop():
    # Reported by nimadflow on cosai-oasis/ws4-secure-design-agentic-systems#410.
    last_hop = {v["id"] for v in REACQUISITION if v["id"].endswith("-hop-2")}
    assert {v["id"].removesuffix("-interior") for v in INTERIOR} == last_hop
    assert all(len(v["input"]["chain"]) == 4 for v in INTERIOR)


@pytest.mark.parametrize("vector", INTERIOR, ids=lambda v: v["id"])
def test_a_last_hop_only_verifier_accepts_each_interior_vector(vector):
    assert _run(_last_hop_only_verifier(), vector) is True


def test_the_last_hop_only_verifier_passes_every_other_attenuation_vector():
    # Without the interior cases this control passes the whole suite.
    control = _last_hop_only_verifier()
    others = [v for v in attenuation_vectors() if v not in INTERIOR]
    assert all(_run(control, v) is v["expect"]["valid"] for v in others)


def test_the_four_hop_valid_chain_is_accepted():
    vector = next(v for v in attenuation_vectors() if v["id"] == "attenuation/valid/four-hop-narrowing")
    assert len(vector["input"]["chain"]) == 4
    assert _run(delegation.verify_delegation_chain, vector) is True


@pytest.mark.parametrize("position", [2, 3])
def test_skipping_the_parent_comparison_at_any_one_position_is_caught(position):
    # Hop 1's parent is the root, so skipping it changes nothing.
    mutant = _skip_parent_at(position)
    assert any(_run(mutant, v) is not v["expect"]["valid"] for v in attenuation_vectors())
