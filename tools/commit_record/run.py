"""Evaluate the draft commit-record-v1 vectors with the reference verifier.

Run: python tools/commit_record/run.py [--json]
"""
from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from ada_ledger.canonical_json import parse_json_strict, sha256_json
from ada_ledger.commit_record import (
    HopRevocation,
    delegatee_keys,
    order_commit_against_revocation,
    verify_commit_record,
)
from ada_ledger.delegation import delegation_digest, verify_delegation_chain

VECTORS = Path(__file__).resolve().parents[2] / "conformance" / "commit-record-v1" / "vectors.json"


def evaluate(corpus: dict) -> list[dict]:
    chain = corpus["delegation_chain"]
    verify_delegation_chain(
        chain, trusted_root_keys=corpus["trusted_root_keys"],
        expected_root_issuer=corpus["expected_root_issuer"], expected_audience=corpus["expected_audience"],
        required_action=corpus["required_action"], required_resource=corpus["required_resource"],
        now=datetime.fromtimestamp(corpus["receipt_time_unix"], UTC))
    if sha256_json(corpus["invocation"]) != corpus["invocation_digest"]:
        raise ValueError("invocation digest does not match the invocation")
    digests = [delegation_digest(e) for e in chain]
    rows = []
    for case in corpus["cases"]:
        envelope = case["commit_record"]
        verified = verify_commit_record(
            envelope, trusted_committer_keys=corpus["trusted_committer_keys"],
            expected_committer=corpus["expected_committer"], expected_chain_digests=digests,
            expected_invocation_digest=corpus["invocation_digest"], agent_keys=delegatee_keys(chain),
            expected_action=corpus["required_action"], expected_resource=corpus["required_resource"])
        rev = case["revocation"]
        result = order_commit_against_revocation(
            verified, envelope,
            HopRevocation(rev["subject_digest"], rev["effective_at"], corpus["revocation_precision_ms"], rev))
        got = {"order": result.order.value, "basis": result.basis}
        rows.append({"id": case["id"], "expected": case["expected"], "actual": got,
                     "pass": got == case["expected"]})
    return rows


def main(argv: list[str]) -> int:
    rows = evaluate(parse_json_strict(VECTORS.read_bytes()))
    if "--json" in argv:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(("PASS" if row["pass"] else "FAIL"), row["id"], row["actual"]["order"], row["actual"]["basis"])
    return 0 if all(row["pass"] for row in rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
