# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
from importlib.resources import files

import pytest

from ada_ledger.conformance_reference import ReferenceConformanceTarget
from adae_conformance.revocation_event_v1 import build_revocation_event_probes
from adae_conformance.runner import run_conformance_suite


@pytest.mark.asyncio
async def test_reference_revocation_event_target_matches_published_vectors():
    probes = build_revocation_event_probes()
    report = await run_conformance_suite(ReferenceConformanceTarget(), probes)
    assert report["suite_id"] == "adae.revocation-event.v1"
    assert report["summary"]["fail"] == 0
    assert report["summary"]["error"] == 0
    assert report["summary"]["pass"] == report["summary"]["total"] == 32


def test_revocation_event_manifest_and_probe_ids_match():
    manifest = json.loads(
        files("adae_conformance").joinpath("revocation_event_v1.json").read_text(
            encoding="utf-8"
        )
    )
    probes = build_revocation_event_probes()
    assert manifest["suite_id"] == "adae.revocation-event.v1"
    assert [case["id"] for case in manifest["cases"]] == [
        probe.case_id for probe in probes
    ]
    assert all("expected_decision" not in probe.request for probe in probes)
    assert all("expected" not in probe.request for probe in probes)


@pytest.mark.asyncio
async def test_revocation_event_conformance_report_does_not_disclose_probe_material():
    class RejectEverything:
        async def evaluate(self, request):
            assert "expected" not in request
            assert "expected_decision" not in request
            return {
                "decision": "reject",
                "tenant_id": "tenant-private",
                "authority_public_jwk": {"x": "public-but-private-context"},
                "compact_jws": "signed-secret-event-token",
                "private_key": "synthetic-private-key",
            }

    report = await run_conformance_suite(
        RejectEverything(), build_revocation_event_probes()
    )
    rendered = json.dumps(report)
    assert "tenant-private" not in rendered
    assert "public-but-private-context" not in rendered
    assert "signed-secret-event-token" not in rendered
    assert "synthetic-private-key" not in rendered
    assert "private_key" not in rendered
    assert report["summary"]["fail"] == 3  # the valid control and two signed compatibility controls
