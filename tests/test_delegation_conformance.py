from __future__ import annotations

import json
from importlib.resources import files

import pytest

from ada_ledger.conformance_reference import ReferenceDelegationTarget
from adae_conformance.delegation_chain_v1 import build_delegation_chain_probes
from adae_conformance.runner import run_conformance_suite


@pytest.mark.asyncio
async def test_reference_delegation_verifier_matches_every_published_vector():
    probes = build_delegation_chain_probes()
    report = await run_conformance_suite(ReferenceDelegationTarget(), probes)
    assert report["suite_id"] == "adae.delegation-chain.v1"
    assert report["summary"]["fail"] == 0
    assert report["summary"]["error"] == 0
    assert report["summary"]["pass"] == report["summary"]["total"] == 31


def test_delegation_manifest_and_probe_ids_match():
    manifest = json.loads(
        files("adae_conformance").joinpath("delegation_chain_v1.json").read_text(
            encoding="utf-8"
        )
    )
    assert manifest["suite_id"] == "adae.delegation-chain.v1"
    assert [case["id"] for case in manifest["cases"]] == [
        probe.case_id for probe in build_delegation_chain_probes()
    ]


@pytest.mark.asyncio
async def test_delegation_conformance_report_does_not_disclose_probe_material():
    class RejectEverything:
        async def evaluate(self, request):
            assert "expected" not in request
            assert "expected_decision" not in request
            return {
                "decision": "reject",
                "reason_code": "private-key-material-must-not-appear",
                "private_key": "conformance-private-key-fixture",
                "identity": "org:acme",
            }

    report = await run_conformance_suite(RejectEverything(), build_delegation_chain_probes())
    rendered = json.dumps(report)
    assert "conformance-private-key-fixture" not in rendered
    assert "private_key" not in rendered
    assert "org:acme" not in rendered
    assert report["summary"]["fail"] == len(_accept_ids())  # every accept control is rejected


def _accept_ids() -> set[str]:
    return {probe.case_id for probe in build_delegation_chain_probes() if probe.expected == "accept"}


def test_delegation_corpus_has_accept_and_reject_vectors():
    decisions = [probe.expected for probe in build_delegation_chain_probes()]
    assert decisions.count("accept") >= 1
    assert decisions.count("reject") >= 1
    assert _accept_ids() == {"DEL-001", "DEL-002"}


@pytest.mark.asyncio
async def test_reject_all_verifier_fails_exactly_the_accept_vectors():
    class RejectAll:
        def evaluate(self, request):
            return {"decision": "reject"}

    report = await run_conformance_suite(RejectAll(), build_delegation_chain_probes())
    assert report["summary"]["error"] == 0
    assert report["summary"]["fail"] == len(_accept_ids()) >= 1
    failed = {result["id"] for result in report["results"] if result["outcome"] == "FAIL"}
    assert failed == _accept_ids()
