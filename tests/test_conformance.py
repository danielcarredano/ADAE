"""Item 7: conformance vectors, runner, HTTP adapter and red-team harness."""
from __future__ import annotations

import asyncio
import json
import os
import threading
from pathlib import Path

import pytest

from conformance.adapter import HttpAdapter, LocalAdapter, serve_local_adapter
from conformance.runner import DEFAULT_VECTORS, main, run_vectors
from conformance.vectors import SUITES, all_vectors, load_vectors


def test_committed_vectors_are_reproducible_and_cover_every_suite():
    committed = sorted(load_vectors(DEFAULT_VECTORS), key=lambda item: item["id"])
    fresh = sorted(json.loads(json.dumps(all_vectors())), key=lambda item: item["id"])
    assert committed == fresh
    suites = {item["suite"] for item in committed}
    assert suites == set(SUITES)
    for suite in suites:
        expectations = {item["expect"]["valid"] for item in committed if item["suite"] == suite}
        assert expectations == {True, False}, suite  # every suite has positive and negative vectors
    assert len({item["id"] for item in committed}) == len(committed)


def test_local_implementation_passes_every_vector(tmp_path):
    report_path = tmp_path / "report.json"
    assert main(["run", "--target", "local", "--report", str(report_path)]) == 0
    report = json.loads(report_path.read_text())
    assert report["failed"] == 0 and report["passed"] == report["total"] >= 50


def test_http_adapter_runs_the_same_suite_against_a_remote_implementation():
    server = serve_local_adapter()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        report = run_vectors(HttpAdapter(f"http://127.0.0.1:{server.server_address[1]}"), all_vectors())
    finally:
        server.shutdown()
    assert report["failed"] == 0


def test_a_permissive_implementation_fails_the_suite():
    class AcceptEverything:
        name = "accept-everything"

        def evaluate(self, vector):
            return {"valid": True}

    report = run_vectors(AcceptEverything(), all_vectors())
    assert report["failed"] == sum(not item["expect"]["valid"] for item in all_vectors())
    unreachable = run_vectors(HttpAdapter("http://127.0.0.1:9", timeout=0.5), all_vectors()[:2])
    assert unreachable["failed"] == 2


def test_check_vectors_detects_drift(tmp_path):
    for path in DEFAULT_VECTORS.glob("*.json"):
        (tmp_path / path.name).write_text(path.read_text())
    assert main(["check-vectors", "--dir", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "receipts.json").read_text())
    data[0]["expect"]["valid"] = not data[0]["expect"]["valid"]
    (tmp_path / "receipts.json").write_text(json.dumps(data))
    assert main(["check-vectors", "--dir", str(tmp_path)]) == 1
    assert isinstance(LocalAdapter().evaluate(data[0]), dict)


DSN = os.getenv("ADA_TEST_DATABASE_URL")


@pytest.mark.skipif(not DSN or not os.getenv("ADA_TEST_BASE_DATABASE_URL"), reason="needs PostgreSQL")
def test_every_red_team_attack_is_blocked_and_the_control_succeeds(tmp_path):
    from conformance.redteam.harness import ATTACKS, run_attacks

    report = asyncio.run(run_attacks(DSN))
    (tmp_path / "redteam.json").write_text(json.dumps(report))
    assert report["control_passed"], report["control_failures"]
    assert report["attacks"] == len(ATTACKS) >= 16
    assert report["not_blocked"] == [], [r for r in report["results"] if not r["blocked"]]
    assert Path(tmp_path / "redteam.json").exists()



def test_redteam_runs_use_distinct_tenant_scoped_trust_domains():
    from conformance.redteam.env import Env

    first = Env("postgresql://unused")
    second = Env("postgresql://unused")

    assert first.trust_domain != second.trust_domain
    assert first.CONSUMER == f"spiffe://{first.trust_domain}/ns/prod/adae-executor"
    assert second.CONSUMER == f"spiffe://{second.trust_domain}/ns/prod/adae-executor"
