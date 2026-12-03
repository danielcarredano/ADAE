# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
from importlib.resources import files

import pytest

from ada_ledger.conformance_reference import ReferenceConformanceTarget
from adae_conformance.revocation_request_v1 import build_revocation_request_probes
from adae_conformance.runner import run_conformance_suite


@pytest.mark.asyncio
async def test_revocation_request_reference_target_matches_public_vectors():
    probes = build_revocation_request_probes()
    report = await run_conformance_suite(ReferenceConformanceTarget(), probes)
    assert report["suite_id"] == "adae.revocation-request.v1"
    assert report["summary"]["total"] == 22
    assert report["summary"]["fail"] == 0
    assert report["summary"]["error"] == 0
    assert report["summary"]["pass"] == 22


def test_revocation_request_manifest_matches_probe_ids_and_discloses_no_verdicts():
    manifest = json.loads(
        files("adae_conformance").joinpath("revocation_request_v1.json").read_text(encoding="utf-8")
    )
    probes = build_revocation_request_probes()
    assert [case["id"] for case in manifest["cases"]] == [probe.case_id for probe in probes]
    assert all("expected_decision" not in probe.request for probe in probes)
    assert all("expected" not in probe.request for probe in probes)
    assert all(probe.suite_id == manifest["suite_id"] for probe in probes)


def test_revocation_request_reference_rejects_all_when_target_is_unavailable():
    class RejectEverything:
        def evaluate(self, request):
            assert "expected_decision" not in request
            return {"decision": "reject"}

    probes = build_revocation_request_probes()
    report = __import__("asyncio").run(run_conformance_suite(RejectEverything(), probes))
    assert report["summary"]["fail"] == 4
    assert report["summary"]["pass"] == 18
