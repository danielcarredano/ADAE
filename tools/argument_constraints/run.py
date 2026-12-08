#!/usr/bin/env python3
"""Run the published, offline ADAE argument-constraints v1 vectors."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_VECTORS = (
    REPOSITORY_ROOT / "conformance" / "argument-constraints-v1" / "vectors.json"
)

# Support running directly from a source checkout without an editable install.
sys.path.insert(0, str(REPOSITORY_ROOT / "src"))

from ada_ledger.argument_constraints import verify_argument_constraints_chain
from ada_ledger.canonical_json import parse_json_strict
from ada_ledger.delegation import verify_delegation_chain


def run_vectors(path: Path) -> dict[str, Any]:
    corpus = parse_json_strict(path.read_bytes())
    timestamp = corpus["verification_time_unix"]
    now = datetime.fromtimestamp(timestamp, tz=UTC)
    chain = corpus["delegation_chain"]
    sidecars = corpus["argument_constraints_chain"]
    trust = corpus["trusted_root_keys"]
    verified_ids = verify_delegation_chain(
        chain,
        trusted_root_keys=trust,
        expected_root_issuer=corpus["expected_root_issuer"],
        expected_audience=corpus["expected_audience"],
        required_action=corpus["required_action"],
        required_resource=corpus["required_resource"],
        now=now,
    )
    results = []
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
            reason = None
        except (ValueError, TypeError) as exc:
            actual = "deny"
            reason = type(exc).__name__
        results.append(
            {
                "id": case["id"],
                "expected": case["expected"],
                "actual": actual,
                "match": actual == case["expected"],
                "reason": reason,
            }
        )
    passed = sum(item["match"] for item in results)
    return {
        "suite": corpus["suite"],
        "profile": corpus["profile"],
        "delegation_ids": list(verified_ids),
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=Path, default=DEFAULT_VECTORS)
    parser.add_argument(
        "--json", action="store_true", help="print machine-readable JSON"
    )
    args = parser.parse_args()
    try:
        report = run_vectors(args.vectors)
    except Exception as exc:  # noqa: BLE001 - CLI reports verification failures without traceback
        print(
            f"vector suite failed to load or verify: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"{report['suite']} — {report['passed']}/{report['total']} cases matched")
        for result in report["results"]:
            status = "PASS" if result["match"] else "FAIL"
            suffix = f" ({result['reason']})" if result["reason"] else ""
            print(
                f"{status} {result['id']}: expected {result['expected']}, got {result['actual']}{suffix}"
            )
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
