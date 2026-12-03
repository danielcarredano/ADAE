from __future__ import annotations

import pytest

from ada_ledger.revocation_graph import RevocationGraphError, compute_revocation_cascade

ROOT = "a" * 64
CHILD = "b" * 64
GRANDCHILD = "c" * 64
SIBLING = "d" * 64
KEY_A = "1" * 64
KEY_D = "2" * 64


def event(jti, subject_type, digest, *, tenant="tenant-a", effective=100):
    return {
        "jti": jti, "iss": "urn:authority:security", "tenant_id": tenant, "subject_type": subject_type,
        "subject_digest": "sha256:" + digest, "reason_code": "key_compromise",
        "effective_at": effective,
    }


def graph():
    parents = {ROOT: None, CHILD: ROOT, GRANDCHILD: CHILD, SIBLING: ROOT}
    dependencies = {KEY_A: [CHILD], KEY_D: [SIBLING]}
    return parents, dependencies


def test_root_delegation_revocation_cascades_to_all_descendants():
    parents, dependencies = graph()
    result = compute_revocation_cascade(
        parents, dependencies, [event("r1", "delegation", ROOT)],
        tenant_id="tenant-a", now_epoch=200,
    )
    assert set(result) == {ROOT, CHILD, GRANDCHILD, SIBLING}
    assert result[GRANDCHILD][0].cascade_depth == 2


def test_key_revocation_invalidates_only_dependent_branch_and_descendants():
    parents, dependencies = graph()
    result = compute_revocation_cascade(
        parents, dependencies, [event("r2", "executor_key", KEY_A)],
        tenant_id="tenant-a", now_epoch=200,
    )
    assert set(result) == {CHILD, GRANDCHILD}
    assert SIBLING not in result and ROOT not in result


def test_child_delegation_revocation_preserves_sibling_branch():
    parents, dependencies = graph()
    result = compute_revocation_cascade(
        parents, dependencies, [event("r3", "delegation", CHILD)],
        tenant_id="tenant-a", now_epoch=200,
    )
    assert set(result) == {CHILD, GRANDCHILD}
    assert SIBLING not in result and ROOT not in result


def test_revocation_graph_rejects_cycles():
    parents = {ROOT: CHILD, CHILD: ROOT}
    with pytest.raises(RevocationGraphError, match="cycle"):
        compute_revocation_cascade(
            parents, {}, [], tenant_id="tenant-a", now_epoch=200,
        )


def test_revocation_graph_rejects_cross_tenant_events():
    parents, dependencies = graph()
    with pytest.raises(RevocationGraphError, match="different tenant"):
        compute_revocation_cascade(
            parents, dependencies, [event("r4", "delegation", ROOT, tenant="tenant-b")],
            tenant_id="tenant-a", now_epoch=200,
        )


def test_future_effective_revocation_is_not_applied_early():
    parents, dependencies = graph()
    # L8: a future-effective revocation is ignored (not active yet) instead of
    # aborting evaluation of every other revocation in the graph.
    impacts = compute_revocation_cascade(
        parents, dependencies,
        [event("r5", "delegation", ROOT, effective=300), event("r5b", "delegation", CHILD)],
        tenant_id="tenant-a", now_epoch=200,
    )
    assert ROOT not in impacts
    assert CHILD in impacts


def test_dependency_index_cannot_reference_unknown_delegation():
    with pytest.raises(RevocationGraphError, match="unknown delegation"):
        compute_revocation_cascade(
            {ROOT: None}, {KEY_A: [CHILD]}, [event("r6", "executor_key", KEY_A)],
            tenant_id="tenant-a", now_epoch=200,
        )

