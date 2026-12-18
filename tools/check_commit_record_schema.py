"""Check schemas/commit-record-v1.schema.json against the reference code.

Alpha. Builds commit records with ada_ledger.commit_record.sign_commit_record
and checks that:

* every record the reference verifier accepts is valid under the schema;
* structural mutations are rejected by BOTH the schema and the verifier.

Run: python tools/check_commit_record_schema.py   (needs `jsonschema` installed)
Exit status is non-zero on any disagreement.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

from ada_ledger.commit_record import (
    CommitRecordError,
    sign_commit_record,
    verify_commit_record,
)
from ada_ledger.signing import LocalEd25519Signer

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "commit-record-v1.schema.json").read_text())
Draft202012Validator.check_schema(SCHEMA)
ENVELOPE = Draft202012Validator(SCHEMA)

SERVER = LocalEd25519Signer.generate("server-key")
AGENT = LocalEd25519Signer.generate("agent-key")
CHAIN = ["a" * 64, "b" * 64]
INVOCATION = "c" * 64


def payload(**over):
    body = {
        "version": "adae-commit/1", "id": "commit-1", "chain_digests": list(CHAIN),
        "invocation_digest": INVOCATION, "effect_id": "effect-1", "action": "calendar.write",
        "resource": "calendar:slot-3", "outcome": "committed", "committer": "service:calendar",
        "committer_key_id": "server-key", "committed_at_ms": 1_800_000_020_000,
        "time_precision_ms": 1000, "log_id": None,
    }
    body.update(over)
    return body


def verifier_accepts(envelope):
    try:
        verify_commit_record(envelope, trusted_committer_keys={"server-key": SERVER.public_jwk()},
                             expected_committer="service:calendar", expected_chain_digests=CHAIN,
                             expected_invocation_digest=INVOCATION, agent_keys=[AGENT.public_jwk()])
        return True
    except CommitRecordError:
        return False


def main() -> int:
    failures = []
    valid = [sign_commit_record(payload(), SERVER._private),
             sign_commit_record(payload(log_id="log.example/commits", time_precision_ms=0), SERVER._private),
             sign_commit_record(payload(time_precision_ms=None), SERVER._private)]
    for i, env in enumerate(valid):
        if not verifier_accepts(env):
            failures.append(f"reference verifier rejected valid record {i}")
        errors = list(ENVELOPE.iter_errors(env))
        if errors:
            failures.append(f"schema rejected valid record {i}: {errors[0].message}")

    mutations = {
        "unknown field": lambda p: p.update(extra=1),
        "missing field": lambda p: p.pop("time_precision_ms"),
        "missing log_id": lambda p: p.pop("log_id"),
        "wrong version": lambda p: p.update(version="adae-commit/2"),
        "empty id": lambda p: p.update(id=""),
        "empty committer": lambda p: p.update(committer=""),
        "uppercase digest": lambda p: p.update(invocation_digest="C" * 64),
        "short digest": lambda p: p.update(invocation_digest="c" * 63),
        "empty chain": lambda p: p.update(chain_digests=[]),
        "duplicate chain digest": lambda p: p.update(chain_digests=["a" * 64, "a" * 64]),
        "other outcome": lambda p: p.update(outcome="accepted"),
        "bool time": lambda p: p.update(committed_at_ms=True),
        "float time": lambda p: p.update(committed_at_ms=1.5),
        "negative time": lambda p: p.update(committed_at_ms=-1),
        "precision too large": lambda p: p.update(time_precision_ms=3_600_001),
        "negative precision": lambda p: p.update(time_precision_ms=-1),
        "string precision": lambda p: p.update(time_precision_ms="1000"),
        "bool precision": lambda p: p.update(time_precision_ms=False),
        "float precision": lambda p: p.update(time_precision_ms=1.5),
        "empty log_id": lambda p: p.update(log_id=""),
        "numeric log_id": lambda p: p.update(log_id=7),
    }
    for name, mutate in mutations.items():
        p = payload()
        mutate(p)
        env = sign_commit_record(p, SERVER._private)
        schema_ok = not list(ENVELOPE.iter_errors(env))
        verify_ok = verifier_accepts(env)
        if schema_ok or verify_ok:
            failures.append(f"mutation '{name}': schema_ok={schema_ok} verifier_ok={verify_ok}")

    padded = copy.deepcopy(valid[0])
    padded["signature"] += "=="
    if not list(ENVELOPE.iter_errors(padded)) or verifier_accepts(padded):
        failures.append("padded signature accepted")
    extra = copy.deepcopy(valid[0])
    extra["inclusion"] = {}
    if not list(ENVELOPE.iter_errors(extra)) or verifier_accepts(extra):
        failures.append("envelope with extra member accepted")

    for line in failures:
        print("FAIL:", line)
    print(f"checked {len(valid)} valid records and {len(mutations) + 2} invalid ones; "
          f"{len(failures)} disagreement(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
