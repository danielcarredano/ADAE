#!/usr/bin/env python3
"""Aggregate repeated, redacted ADAE conformance runner reports."""
from __future__ import annotations

import argparse
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any


def percentile(values: list[float], quantile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[max(0, math.ceil(quantile * len(ordered)) - 1)], 3)


def aggregate(report_dir: Path) -> dict[str, Any]:
    reports: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for path in sorted(report_dir.glob("*-run-*.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        reports[str(report["suite_id"])].append(report)
    if not reports:
        raise ValueError(f"no *-run-*.json reports found in {report_dir}")

    suites: list[dict[str, Any]] = []
    for suite_id, runs in sorted(reports.items()):
        hashes = {run.get("suite_corpus_sha256") for run in runs}
        targets = {(run.get("target"), json.dumps(run.get("benchmark_context", {}), sort_keys=True)) for run in runs}
        totals = {run["summary"]["total"] for run in runs}
        if len(hashes) != 1 or len(targets) != 1 or len(totals) != 1:
            raise ValueError(f"inconsistent corpus, target or case count in {suite_id}")
        per_case = [float(item["latency_ms"]) for run in runs for item in run["results"]]
        run_times = [float(run["duration_ms"]) for run in runs]
        suites.append({
            "suite_id": suite_id,
            "suite_corpus_sha256": next(iter(hashes)),
            "target": runs[0]["target"],
            "benchmark_context": runs[0].get("benchmark_context", {}),
            "repetitions": len(runs),
            "cases_per_run": next(iter(totals)),
            "cases_measured": len(per_case),
            "outcomes_across_runs": {
                key: sum(int(run["summary"][key]) for run in runs)
                for key in ("pass", "fail", "error")
            },
            "latency_ms_across_all_cases": {
                "p50": percentile(per_case, 0.50),
                "p95": percentile(per_case, 0.95),
                "p99": percentile(per_case, 0.99),
                "mean": round(statistics.fmean(per_case), 3),
                "min": round(min(per_case), 3),
                "max": round(max(per_case), 3),
            },
            "whole_run_duration_ms": {
                "p50": percentile(run_times, 0.50),
                "p95": percentile(run_times, 0.95),
                "mean": round(statistics.fmean(run_times), 3),
            },
        })
    return {"benchmark_report_version": "1.0", "suites": suites}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report_dir", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    report = aggregate(args.report_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for suite in report["suites"]:
        latency = suite["latency_ms_across_all_cases"]
        outcomes = suite["outcomes_across_runs"]
        print(
            f"{suite['suite_id']}: {outcomes['pass']} pass / "
            f"{outcomes['fail']} fail / {outcomes['error']} errors across "
            f"{suite['repetitions']} runs; p50 {latency['p50']} ms, "
            f"p95 {latency['p95']} ms, p99 {latency['p99']} ms"
        )
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
