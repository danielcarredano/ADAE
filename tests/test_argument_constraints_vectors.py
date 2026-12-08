from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from ada_ledger.argument_constraints import verify_argument_constraints_chain
from ada_ledger.canonical_json import parse_json_strict
from ada_ledger.delegation import verify_delegation_chain

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "conformance" / "argument-constraints-v1" / "vectors.json"


def test_published_argument_constraint_vectors_match_expected_outcomes():
    corpus = parse_json_strict(VECTORS.read_bytes())
    chain = corpus["delegation_chain"]
    sidecars = corpus["argument_constraints_chain"]
    trust = corpus["trusted_root_keys"]
    now = datetime.fromtimestamp(corpus["verification_time_unix"], tz=UTC)

    verified_ids = verify_delegation_chain(
        chain,
        trusted_root_keys=trust,
        expected_root_issuer=corpus["expected_root_issuer"],
        expected_audience=corpus["expected_audience"],
        required_action=corpus["required_action"],
        required_resource=corpus["required_resource"],
        now=now,
    )
    assert len(verified_ids) == len(chain) == len(sidecars)

    for case in corpus["cases"]:
        try:
            verify_argument_constraints_chain(
                chain,
                sidecars,
                trusted_root_keys=trust,
                tool_name=corpus["required_action"],
                arguments=case["arguments"],
            )
            actual = "permit"
        except ValueError:
            actual = "deny"
        assert actual == case["expected"], case["id"]
