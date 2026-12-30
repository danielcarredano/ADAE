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


def _root_only_verifier():
    """Return verify_delegation_chain with every parent limit check pointed at the root."""
    source = textwrap.dedent(inspect.getsource(delegation.verify_delegation_chain))
    block_start = source.index("        if parent is not None:\n            if not audience.issubset")
    block_end = source.index("        verified_ids.append")
    block = source[block_start:block_end]
    mutated = block.replace('parent["', 'root_limits["')
    assert mutated != block
    mutated = "        root_limits = payload if parent is None else root_limits\n" + mutated
    source = source[:block_start] + mutated + source[block_end:]
    namespace = dict(vars(delegation))
    exec(compile(source, "<root-only verifier>", "exec"), namespace)  # noqa: S102 - test-only mutant
    return namespace["verify_delegation_chain"]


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
