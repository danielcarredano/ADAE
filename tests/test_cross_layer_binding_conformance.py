from __future__ import annotations

import json
from importlib.resources import files

import pytest

from ada_ledger.conformance_reference import ReferenceCrossLayerTarget
from adae_conformance.cross_layer_binding_v1 import build_cross_layer_binding_probes
from adae_conformance.runner import run_conformance_suite


@pytest.mark.asyncio
async def test_reference_cross_layer_binding_matches_published_vectors():
    probes = build_cross_layer_binding_probes()
    report = await run_conformance_suite(ReferenceCrossLayerTarget(), probes)
    assert report["suite_id"] == "adae.cross-layer-binding.v1"
    assert report["summary"]["fail"] == 0
    assert report["summary"]["error"] == 0
    assert report["summary"]["pass"] == report["summary"]["total"] == 17


def test_cross_layer_manifest_matches_probe_ids():
    manifest = json.loads(
        files("adae_conformance").joinpath("cross_layer_binding_v1.json").read_text(
            encoding="utf-8"
        )
    )
    assert manifest["suite_id"] == "adae.cross-layer-binding.v1"
    assert [case["id"] for case in manifest["cases"]] == [
        probe.case_id for probe in build_cross_layer_binding_probes()
    ]


@pytest.mark.asyncio
async def test_cross_layer_conformance_report_does_not_disclose_probe_identity():
    class RejectEverything:
        async def evaluate(self, request):
            assert "expected" not in request
            assert "expected_decision" not in request
            return {
                "decision": "reject",
                "subject": "spiffe://example.org/ns/prod/gateway",
                "tenant_id": "tenant-private",
                "private_key": "conformance-secret",
            }

    report = await run_conformance_suite(
        RejectEverything(), build_cross_layer_binding_probes()
    )
    rendered = json.dumps(report)
    assert "spiffe://example.org/ns/prod/gateway" not in rendered
    assert "tenant-private" not in rendered
    assert "conformance-secret" not in rendered
    assert "private_key" not in rendered
    assert report["summary"]["fail"] == 1  # the valid binding control is intentionally rejected
