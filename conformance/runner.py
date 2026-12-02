"""``adae-conformance``: generate vectors and run them against an implementation."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .adapter import HttpAdapter, LocalAdapter
from .vectors import all_vectors, load_vectors, write_vectors

DEFAULT_VECTORS = Path(__file__).with_name("vectors")


def run_vectors(adapter, vectors: list[dict[str, Any]]) -> dict[str, Any]:
    results = []
    for vector in vectors:
        outcome = adapter.evaluate(vector)
        passed = outcome.get("valid") == vector["expect"]["valid"]
        results.append({"id": vector["id"], "suite": vector["suite"], "expected_valid": vector["expect"]["valid"],
                        "actual_valid": outcome.get("valid"), "passed": passed, "reason": outcome.get("reason")})
    by_suite: dict[str, Counter] = {}
    for item in results:
        by_suite.setdefault(item["suite"], Counter())["passed" if item["passed"] else "failed"] += 1
    return {
        "profile": "adae-conformance-report/1",
        "suite_version": __version__,
        "implementation": adapter.name,
        "generated_at": datetime.now(UTC).isoformat(),
        "total": len(results),
        "passed": sum(item["passed"] for item in results),
        "failed": sum(not item["passed"] for item in results),
        "suites": {suite: dict(counts) for suite, counts in sorted(by_suite.items())},
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="adae-conformance", description="ADAE conformance vectors and runner")
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate", help="(re)write deterministic vector files")
    gen.add_argument("--out", type=Path, default=DEFAULT_VECTORS)
    check = sub.add_parser("check-vectors", help="fail if committed vectors differ from the generator")
    check.add_argument("--dir", type=Path, default=DEFAULT_VECTORS)
    run = sub.add_parser("run", help="run vectors against an implementation")
    run.add_argument("--target", choices=("local", "http"), default="local")
    run.add_argument("--url", help="base URL for --target http")
    run.add_argument("--vectors", type=Path, default=DEFAULT_VECTORS)
    run.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    if args.command == "generate":
        for path in write_vectors(args.out):
            print(path)
        return 0
    if args.command == "check-vectors":
        committed = sorted(load_vectors(args.dir), key=lambda item: item["id"])
        fresh = sorted(json.loads(json.dumps(all_vectors())), key=lambda item: item["id"])
        if committed != fresh:
            print("committed vectors are stale; run `adae-conformance generate`", file=sys.stderr)
            return 1
        print(f"{len(committed)} vectors are reproducible")
        return 0
    if args.target == "http" and not args.url:
        parser.error("--url is required for --target http")
    adapter = LocalAdapter() if args.target == "local" else HttpAdapter(args.url)
    vectors = load_vectors(args.vectors) if args.vectors.exists() and any(args.vectors.glob("*.json")) else all_vectors()
    report = run_vectors(adapter, vectors)
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.report:
        args.report.write_text(text + "\n")
    summary = {k: report[k] for k in ("implementation", "total", "passed", "failed", "suites")}
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
