# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import asyncio
import json
from importlib.resources import files

import pytest

from ada_ledger.conformance_reference import ReferenceSpiffeTarget
from adae_conformance.runner import (
    build_spiffe_jwt_svid_probes,
    junit_xml,
    run_conformance_suite,
)


@pytest.mark.asyncio
async def test_reference_verifier_matches_every_published_spiffe_vector():
    report = await run_conformance_suite(ReferenceSpiffeTarget())
    assert report["summary"]["fail"] == 0
    assert report["summary"]["error"] == 0
    assert report["summary"]["pass"] == report["summary"]["total"] == 22
    assert report["report_version"] == "1.2"
    assert len(report["suite_corpus_sha256"]) == 64
    latency = report["metrics"]["latency_ms"]
    assert latency["count"] == 22
    assert 0 <= latency["min"] <= latency["mean"] <= latency["max"]
    assert latency["p50"] <= latency["p95"] <= latency["p99"] <= latency["max"]
    assert all(result["latency_ms"] >= 0 for result in report["results"])


def test_suite_manifest_and_runtime_probe_ids_match():
    manifest = json.loads(
        files("adae_conformance").joinpath("spiffe_jwt_svid_v1.json").read_text(
            encoding="utf-8"
        )
    )
    manifest_ids = [case["id"] for case in manifest["cases"]]
    probe_ids = [probe.case_id for probe in build_spiffe_jwt_svid_probes()]
    assert manifest["suite_id"] == "adae.spiffe-jwt-svid.v1"
    assert manifest_ids == probe_ids
    assert len(set(probe_ids)) == len(probe_ids)


@pytest.mark.asyncio
async def test_adapter_never_receives_expected_decision_and_report_is_redacted():
    class RejectEverything:
        async def evaluate(self, request):
            assert "expected" not in request
            assert "expected_decision" not in request
            return {
                "decision": "reject",
                "reason_code": "JWT=adae-conformance-token",
                "identity": "spiffe://conformance.example/ns/test/sa/agent",
            }

    report = await run_conformance_suite(RejectEverything())
    assert report["summary"]["fail"] == 2
    rendered = json.dumps(report)
    assert "adae-conformance-token" not in rendered
    assert "spiffe://conformance.example" not in rendered
    assert "private_key" not in rendered
    assert "JWT=adae-conformance-token" not in rendered
    assert '"identity"' not in rendered
    assert report["target"] == "RejectEverything"


def test_junit_output_contains_only_case_results():
    report = asyncio.run(run_conformance_suite(ReferenceSpiffeTarget()))
    xml = junit_xml(report)
    assert '<testsuite name="adae.spiffe-jwt-svid.v1"' in xml
    assert 'tests="22"' in xml
    assert 'time="' in xml
    assert "adae-conformance-token" not in xml
