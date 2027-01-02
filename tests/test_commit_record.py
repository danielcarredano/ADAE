from __future__ import annotations

import copy
import importlib.util
from pathlib import Path

import pytest

from ada_ledger.commit_record import (
    CommitOrder,
    CommitRecordError,
    HopRevocation,
    LogHead,
    LogInclusion,
    commit_preceded_revocations,
    order_commit_against_revocation,
    sign_commit_record,
    verify_commit_record,
)
from ada_ledger.signing import LocalEd25519Signer
from ada_ledger.transparency import build_inclusion_proof, merkle_root

ROOT = Path(__file__).resolve().parents[1]
SERVER = LocalEd25519Signer.generate("server-key")
AGENT = LocalEd25519Signer.generate("agent-key")
CHAIN = ["a" * 64, "b" * 64]
INVOCATION = "c" * 64
T = 1_800_000_000
LOG = "log.example/commits"


def payload(**over):
    body = {
        "version": "adae-commit/1", "id": "commit-1", "chain_digests": list(CHAIN),
        "invocation_digest": INVOCATION, "effect_id": "effect-1", "action": "calendar.write",
        "resource": "calendar:slot-3", "outcome": "committed", "committer": "service:calendar",
        "committer_key_id": "server-key", "committed_at_ms": (T + 20) * 1000,
        "time_precision_ms": 1000, "log_id": None,
    }
    body.update(over)
    return body


def verify(envelope, **over):
    args = {"trusted_committer_keys": {"server-key": SERVER.public_jwk()},
                "expected_committer": "service:calendar", "expected_chain_digests": CHAIN,
                "expected_invocation_digest": INVOCATION, "agent_keys": [AGENT.public_jwk()]}
    args.update(over)
    return verify_commit_record(envelope, **args)


def revocation_record(effective_at, target=CHAIN[0]):
    return {"jti": f"rev-{effective_at}", "iss": "org:principal", "tenant_id": "t", "subject_type": "delegation",
            "subject_digest": target, "reason_code": "revoked", "effective_at": effective_at}


def revocation(effective_at, precision_ms=1000, target=CHAIN[0], inclusion=None):
    return HopRevocation(target, effective_at, precision_ms, revocation_record(effective_at, target), inclusion)


def order(commit_at_s, precision_ms, rev_at_s, rev_precision_ms):
    env = sign_commit_record(payload(committed_at_ms=commit_at_s * 1000, time_precision_ms=precision_ms),
                             SERVER._private)
    return order_commit_against_revocation(verify(env), env, revocation(rev_at_s, rev_precision_ms))


# ------------------------------------------------------------------ record verification


def test_valid_record_verifies():
    env = sign_commit_record(payload(), SERVER._private)
    verified = verify(env, expected_action="calendar.write", expected_resource="calendar:slot-3")
    assert verified.payload["committer"] == "service:calendar"


def test_record_with_no_stated_precision_verifies():
    env = sign_commit_record(payload(time_precision_ms=None), SERVER._private)
    assert verify(env).payload["time_precision_ms"] is None


@pytest.mark.parametrize("bad", [-1, 3_600_001, True, 1.5, "1000"])
def test_bad_precision_is_refused(bad):
    env = sign_commit_record(payload(time_precision_ms=bad), SERVER._private)
    with pytest.raises(CommitRecordError, match="time_precision_ms"):
        verify(env)


def test_precision_member_is_still_required():
    body = payload()
    del body["time_precision_ms"]
    env = sign_commit_record(body, SERVER._private)
    with pytest.raises(CommitRecordError, match="missing or unknown"):
        verify(env)


def test_null_precision_cannot_be_swapped_in():
    env = sign_commit_record(payload(), SERVER._private)
    env["payload"]["time_precision_ms"] = None
    with pytest.raises(CommitRecordError, match="signature"):
        verify(env)


@pytest.mark.parametrize("field,value", [
    ("committed_at_ms", (T + 1) * 1000), ("time_precision_ms", 0), ("chain_digests", ["a" * 64]),
    ("invocation_digest", "d" * 64), ("committer", "service:other"),
])
def test_tampered_payload_fails_signature(field, value):
    env = sign_commit_record(payload(), SERVER._private)
    env["payload"][field] = value
    with pytest.raises(CommitRecordError, match="signature"):
        verify(env)


def test_untrusted_committer_key_is_refused():
    other = LocalEd25519Signer.generate("server-key")
    env = sign_commit_record(payload(), other._private)
    with pytest.raises(CommitRecordError, match="signature"):
        verify(env)
    env = sign_commit_record(payload(committer_key_id="unknown"), SERVER._private)
    with pytest.raises(CommitRecordError, match="not trusted"):
        verify(env)


def test_record_signed_by_agent_key_is_refused():
    env = sign_commit_record(payload(committer_key_id="agent-key"), AGENT._private)
    with pytest.raises(CommitRecordError, match="agent key"):
        verify(env, trusted_committer_keys={"agent-key": AGENT.public_jwk()})


def test_agent_key_under_another_kid_is_refused():
    renamed = dict(AGENT.public_jwk(), kid="server-alias")
    env = sign_commit_record(payload(committer_key_id="server-alias"), AGENT._private)
    with pytest.raises(CommitRecordError, match="agent key"):
        verify(env, trusted_committer_keys={"server-alias": renamed})


@pytest.mark.parametrize("over,match", [
    ({"expected_chain_digests": ["a" * 64]}, "delegation chain"),
    ({"expected_chain_digests": ["b" * 64, "a" * 64]}, "delegation chain"),
    ({"expected_invocation_digest": "e" * 64}, "invocation"),
    ({"expected_committer": "service:other"}, "committing party"),
    ({"expected_action": "calendar.delete"}, "action"),
    ({"expected_resource": "calendar:slot-4"}, "resource"),
])
def test_binding_mismatch_is_refused(over, match):
    env = sign_commit_record(payload(), SERVER._private)
    with pytest.raises(CommitRecordError, match=match):
        verify(env, **over)


def test_agent_keys_are_required():
    env = sign_commit_record(payload(), SERVER._private)
    with pytest.raises(ValueError):
        verify(env, agent_keys=[])


# ------------------------------------------------------------------ ordering by time


def test_commit_after_revocation_by_time():
    result = order(20, 1000, 15, 1000)
    assert result.order is CommitOrder.AFTER and result.basis == "time"


def test_commit_before_revocation_by_time():
    result = order(11, 1000, 50, 1000)
    assert result.order is CommitOrder.BEFORE and result.basis == "time"


def test_overlapping_windows_are_unresolved():
    result = order(20, 3000, 15, 3000)
    assert result.order is CommitOrder.UNRESOLVED and result.basis is None


def test_touching_windows_are_unresolved():
    # Commit window [19000, 21000] ms after T and revocation window [15000, 19000]: they touch.
    result = order(20, 1000, 15, 4000)
    assert result.order is CommitOrder.UNRESOLVED


def test_same_instant_with_zero_precision_is_unresolved():
    assert order(15, 0, 15, 0).order is CommitOrder.UNRESOLVED
    assert order(16, 0, 15, 0).order is CommitOrder.AFTER


def test_no_stated_precision_is_unresolved():
    for commit_at, rev_at in ((20, 15), (11, 50), (15, 15)):
        result = order(commit_at, None, rev_at, 1000)
        assert result.order is CommitOrder.UNRESOLVED and result.basis is None
        assert result.need == "ordering" and result.commit_window_ms is None
        assert "no precision" in result.reason


def test_decided_orders_need_nothing():
    assert order(20, 1000, 15, 1000).need is None
    assert order(11, 1000, 50, 1000).need is None
    assert order(20, 3000, 15, 3000).need == "ordering"


def test_revocation_precision_must_be_stated_and_bounded():
    env = sign_commit_record(payload(), SERVER._private)
    verified = verify(env)
    for bad in (-1, 3_600_001, True, 1.0):
        with pytest.raises(CommitRecordError):
            order_commit_against_revocation(verified, env, revocation(T + 15, precision_ms=bad))


def test_revocation_of_a_hop_outside_the_chain_is_refused():
    env = sign_commit_record(payload(), SERVER._private)
    with pytest.raises(CommitRecordError, match="hop of the committed chain"):
        order_commit_against_revocation(verify(env), env, revocation(T + 15, target="f" * 64))


def test_middle_hop_revocation_is_ordered():
    env = sign_commit_record(payload(), SERVER._private)
    result = order_commit_against_revocation(verify(env), env, revocation(T + 15, target=CHAIN[1]))
    assert result.order is CommitOrder.AFTER


def test_envelope_must_match_the_verified_commit():
    env = sign_commit_record(payload(), SERVER._private)
    other = sign_commit_record(payload(id="commit-2"), SERVER._private)
    with pytest.raises(CommitRecordError, match="not the verified"):
        order_commit_against_revocation(verify(env), other, revocation(T + 15))


# ------------------------------------------------------------------ ordering by log


def _log(records):
    head = LogHead(LOG, len(records), merkle_root(records))
    proofs = [LogInclusion(LOG, i, len(records), tuple(build_inclusion_proof(records, i)))
              for i in range(len(records))]
    return head, proofs


def _logged(commit_at_s, rev_at_s, commit_first, precision_ms=1000):
    env = sign_commit_record(payload(committed_at_ms=commit_at_s * 1000, time_precision_ms=precision_ms, log_id=LOG),
                             SERVER._private)
    rev = revocation_record(rev_at_s)
    records = [env, rev] if commit_first else [rev, env]
    head, proofs = _log(records)
    commit_inc, rev_inc = (proofs[0], proofs[1]) if commit_first else (proofs[1], proofs[0])
    return env, HopRevocation(CHAIN[0], rev_at_s, 1000, rev, rev_inc), commit_inc, {LOG: head}


def _order_logged(*args, **kwargs):
    env, rev, inc, heads = _logged(*args, **kwargs)
    return order_commit_against_revocation(verify(env), env, rev, commit_inclusion=inc, log_heads=heads)


def test_commit_logged_before_revocation_is_before_when_clocks_overlap():
    result = _order_logged(T + 15, T + 15, commit_first=True)
    assert result.order is CommitOrder.BEFORE and result.basis == f"log:{LOG}"
    assert (result.commit_log_index, result.revocation_log_index) == (0, 1)
    assert result.need is None


def test_commit_logged_before_revocation_is_before_with_no_precision():
    result = _order_logged(T + 15, T + 15, commit_first=True, precision_ms=None)
    assert result.order is CommitOrder.BEFORE and result.basis == f"log:{LOG}"
    assert result.commit_window_ms is None


def test_commit_logged_before_revocation_overrides_clocks():
    # The clocks say the commit came after. A commit record cannot be logged before its commit.
    result = _order_logged(T + 20, T + 15, commit_first=True)
    assert result.order is CommitOrder.BEFORE and result.basis == f"log:{LOG}"


def test_commit_logged_after_revocation_with_overlapping_clocks_is_unresolved():
    result = _order_logged(T + 15, T + 15, commit_first=False)
    assert result.order is CommitOrder.UNRESOLVED and result.basis is None
    assert result.need == "ordering"
    assert (result.commit_log_index, result.revocation_log_index) == (1, 0)
    assert "logged after" in result.reason


def test_commit_logged_after_revocation_with_no_precision_is_unresolved():
    for commit_at, rev_at in ((T + 20, T + 15), (T + 11, T + 50)):
        result = _order_logged(commit_at, rev_at, commit_first=False, precision_ms=None)
        assert result.order is CommitOrder.UNRESOLVED and result.basis is None
        assert result.need == "ordering" and result.commit_window_ms is None


def test_commit_logged_after_revocation_falls_through_to_time():
    # The log places nothing here. Clean windows still decide either way.
    result = _order_logged(T + 11, T + 50, commit_first=False)
    assert result.order is CommitOrder.BEFORE and result.basis == "time"
    result = _order_logged(T + 20, T + 15, commit_first=False)
    assert result.order is CommitOrder.AFTER and result.basis == "time"


def test_different_logs_fall_back_to_time():
    env = sign_commit_record(payload(log_id=LOG), SERVER._private)
    rev = revocation_record(T + 15)
    commit_head, commit_proofs = _log([env])
    other = "log.example/revocations"
    rev_head = LogHead(other, 1, merkle_root([rev]))
    rev_inc = LogInclusion(other, 0, 1, ())
    result = order_commit_against_revocation(
        verify(env), env, HopRevocation(CHAIN[0], T + 15, 1000, rev, rev_inc),
        commit_inclusion=commit_proofs[0], log_heads={LOG: commit_head, other: rev_head})
    assert result.order is CommitOrder.AFTER and result.basis == "time"


def test_only_one_side_in_a_log_falls_back_to_time():
    env, rev, inc, heads = _logged(T + 20, T + 15, commit_first=True)
    bare = HopRevocation(rev.subject_digest, rev.effective_at, rev.precision_ms, rev.record, None)
    result = order_commit_against_revocation(verify(env), env, bare, commit_inclusion=inc, log_heads=heads)
    assert result.order is CommitOrder.AFTER and result.basis == "time"


def test_bad_inclusion_proof_fails_closed_with_no_precision():
    env, rev, inc, heads = _logged(T + 15, T + 15, commit_first=True, precision_ms=None)
    wrong = LogInclusion(LOG, 1, inc.tree_size, inc.proof)
    with pytest.raises(CommitRecordError, match="does not verify"):
        order_commit_against_revocation(verify(env), env, rev, commit_inclusion=wrong, log_heads=heads)


def test_bad_inclusion_proof_fails_closed():
    env, rev, inc, heads = _logged(T + 15, T + 15, commit_first=True)
    wrong = LogInclusion(LOG, 1, inc.tree_size, inc.proof)
    with pytest.raises(CommitRecordError, match="does not verify"):
        order_commit_against_revocation(verify(env), env, rev, commit_inclusion=wrong, log_heads=heads)


def test_inclusion_without_verified_head_fails_closed():
    env, rev, inc, _ = _logged(T + 15, T + 15, commit_first=True)
    with pytest.raises(CommitRecordError, match="no verified head"):
        order_commit_against_revocation(verify(env), env, rev, commit_inclusion=inc, log_heads={})


def test_inclusion_against_another_size_fails_closed():
    env, rev, inc, heads = _logged(T + 15, T + 15, commit_first=True)
    bigger = {LOG: LogHead(LOG, 3, heads[LOG].root_hash)}
    with pytest.raises(CommitRecordError, match="head size"):
        order_commit_against_revocation(verify(env), env, rev, commit_inclusion=inc, log_heads=bigger)


def test_inclusion_for_a_log_the_record_does_not_name_fails_closed():
    env = sign_commit_record(payload(log_id=None), SERVER._private)
    head, proofs = _log([env])
    with pytest.raises(CommitRecordError, match="does not name"):
        order_commit_against_revocation(verify(env), env, revocation(T + 15),
                                        commit_inclusion=proofs[0], log_heads={LOG: head})


def test_revocation_inclusion_needs_its_record():
    env, rev, inc, heads = _logged(T + 15, T + 15, commit_first=True)
    bare = HopRevocation(rev.subject_digest, rev.effective_at, rev.precision_ms, None, rev.inclusion)
    with pytest.raises(CommitRecordError, match="record as its leaf"):
        order_commit_against_revocation(verify(env), env, bare, commit_inclusion=inc, log_heads=heads)


def test_tampered_revocation_record_fails_its_inclusion():
    env, rev, inc, heads = _logged(T + 15, T + 15, commit_first=True)
    changed = copy.deepcopy(dict(rev.record))
    changed["effective_at"] = T + 5
    bad = HopRevocation(rev.subject_digest, T + 5, rev.precision_ms, changed, rev.inclusion)
    with pytest.raises(CommitRecordError, match="does not verify"):
        order_commit_against_revocation(verify(env), env, bad, commit_inclusion=inc, log_heads=heads)


# ------------------------------------------------------------------ aggregate and published artifacts


def test_commit_preceded_revocations_requires_every_order_before():
    before, after, unresolved = order(11, 1000, 50, 1000), order(20, 1000, 15, 1000), order(20, 3000, 15, 3000)
    assert commit_preceded_revocations([before]) is True
    assert commit_preceded_revocations([before, unresolved]) is False
    assert commit_preceded_revocations([before, after]) is False
    no_precision = order(11, None, 50, 1000)
    assert no_precision.order is CommitOrder.UNRESOLVED
    assert commit_preceded_revocations([no_precision]) is False
    assert commit_preceded_revocations([before, no_precision]) is False


def test_commit_logged_after_revocation_is_not_authorized_without_clean_time():
    unresolved = _order_logged(T + 15, T + 15, commit_first=False)
    assert commit_preceded_revocations([unresolved]) is False


def _load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_draft_vectors_match_expected_orders():
    runner = _load(ROOT / "tools" / "commit_record" / "run.py")
    assert runner.main([]) == 0


def test_draft_vectors_are_regenerated_from_source():
    generator = _load(ROOT / "tools" / "commit_record" / "generate.py")
    assert generator.main(["--check"]) == 0


def test_commit_record_schema_agrees_with_verifier():
    pytest.importorskip("jsonschema")
    checker = _load(ROOT / "tools" / "check_commit_record_schema.py")
    assert checker.main() == 0


def test_commit_preceded_revocations_rejects_empty_list():
    with pytest.raises(CommitRecordError):
        commit_preceded_revocations([])
