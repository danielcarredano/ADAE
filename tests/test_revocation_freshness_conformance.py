from __future__ import annotations

import json
from importlib.resources import files

import pytest

from ada_ledger.conformance_reference import ReferenceRevocationTarget
from adae_conformance.revocation_freshness_v1 import build_revocation_freshness_probes
from adae_conformance.runner import run_conformance_suite


@pytest.mark.asyncio
async def test_reference_revocation_target_matches_published_vectors():
    probes = build_revocation_freshness_probes()
    report = await run_conformance_suite(ReferenceRevocationTarget(), probes)
    assert report["suite_id"] == "adae.revocation-freshness.v1"
    assert report["summary"]["fail"] == 0
    assert report["summary"]["error"] == 0
    assert report["summary"]["pass"] == report["summary"]["total"] == 38


def test_revocation_manifest_and_probe_ids_match():
    manifest = json.loads(
        files("adae_conformance").joinpath("revocation_freshness_v1.json").read_text(
            encoding="utf-8"
        )
    )
    assert manifest["suite_id"] == "adae.revocation-freshness.v1"
    assert [case["id"] for case in manifest["cases"]] == [
        probe.case_id for probe in build_revocation_freshness_probes()
    ]


@pytest.mark.asyncio
async def test_revocation_conformance_report_does_not_disclose_probe_material():
    class RejectEverything:
        async def evaluate(self, request):
            assert "expected" not in request
            assert "expected_decision" not in request
            return {
                "decision": "reject",
                "tenant_id": "tenant-private",
                "consumer_id": "consumer-private",
                "compact_jws": "signed-secret-token",
                "private_key": "synthetic-private-key",
            }

    report = await run_conformance_suite(
        RejectEverything(), build_revocation_freshness_probes()
    )
    rendered = json.dumps(report)
    assert "tenant-private" not in rendered
    assert "consumer-private" not in rendered
    assert "signed-secret-token" not in rendered
    assert "synthetic-private-key" not in rendered
    assert "private_key" not in rendered
    assert report["summary"]["fail"] == 4  # three positive freshness controls and one valid ack
