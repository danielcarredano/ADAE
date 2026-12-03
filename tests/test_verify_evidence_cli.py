"""Coverage for the adae-verify-evidence CLI (previously 0%)."""
from __future__ import annotations

import json

import pytest

from ada_ledger.canonical_json import canonicalize_json, sha256_json
from ada_ledger.verify_evidence import main


def bundle():
    params = {"x": 1}
    action = {"jti": "a1", "parameters": params, "parameters_digest": sha256_json(params), "delegation_digest": "d" * 64}
    action_digest = sha256_json(action)
    result_json = {"ok": True}
    verification = {"result_json": result_json, "result_digest": sha256_json(result_json)}
    event = {"tenant_id": "t", "attempt_id": "exec1", "executor_id": "worker", "idempotency_key": "k", "action_digest": action_digest, "sequence_id": 1, "previous_event_digest": None, "action_jti": "a1", "event_type": "claimed"}
    return {
        "profile": "adae-execution-evidence/1",
        "tenant_id": "t", "action_jti": "a1",
        "receipt_context": {
            "tenant_id": "t",
            "action_jti": "a1", "action_digest": action_digest,
            "action_record_json": {**action, "action_digest": action_digest},
            "parameters_json": params, "parameters_digest": sha256_json(params),
            "delegation_digests": ["d" * 64], "verification_json": verification,
            "verification_digest": sha256_json(verification), "evidence_digest": verification["result_digest"],
        },
        "attempt": {"id": "exec1", "executor_id": "worker", "idempotency_key": "k", "tenant_id": "t", "action_jti": "a1", "action_digest": action_digest, "status": "claimed"},
        "events": [{"event_json": event, "event_canonical": canonicalize_json(event).decode(),
                    "event_digest": sha256_json(event), "sequence_id": 1, "previous_event_digest": None,
                    "event_type": "claimed"}],
    }


def test_cli_accepts_a_valid_bundle(tmp_path, monkeypatch, capsys):
    path = tmp_path / "e.json"
    path.write_text(json.dumps(bundle()))
    monkeypatch.setattr("sys.argv", ["adae-verify-evidence", "--consistency-only", str(path)])
    main()
    assert json.loads(capsys.readouterr().out)["valid"] is True


@pytest.mark.parametrize("mutate", [
    lambda b: b["receipt_context"].__setitem__("action_digest", "0" * 64),
    lambda b: b["events"][0].__setitem__("event_digest", "0" * 64),
    lambda b: b.__setitem__("profile", "other"),
    lambda b: b["attempt"].__setitem__("status", "succeeded"),
])
def test_cli_rejects_tampered_bundles(tmp_path, monkeypatch, capsys, mutate):
    data = bundle()
    mutate(data)
    path = tmp_path / "e.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr("sys.argv", ["adae-verify-evidence", "--consistency-only", str(path)])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 1
    assert json.loads(capsys.readouterr().out)["valid"] is False


def test_cli_rejects_unreadable_input(tmp_path, monkeypatch, capsys):
    path = tmp_path / "e.json"
    path.write_text("{not json")
    monkeypatch.setattr("sys.argv", ["adae-verify-evidence", "--consistency-only", str(path)])
    with pytest.raises(SystemExit):
        main()
