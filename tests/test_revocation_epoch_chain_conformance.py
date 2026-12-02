# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import asyncio
import json
from importlib.resources import files

from ada_ledger.conformance_reference import ReferenceConformanceTarget
from adae_conformance.revocation_epoch_chain_v1 import (
    build_revocation_epoch_chain_probes,
)
from adae_conformance.runner import run_conformance_suite


def test_revocation_epoch_chain_reference_target_matches_public_vectors():
    probes = build_revocation_epoch_chain_probes()
    report = asyncio.run(run_conformance_suite(ReferenceConformanceTarget(), probes))
    assert report["suite_id"] == "adae.revocation-epoch-chain.v1"
    assert report["summary"]["total"] == 16
    assert report["summary"]["pass"] == 16
    assert report["summary"]["fail"] == 0
    assert report["summary"]["error"] == 0


def test_revocation_epoch_chain_manifest_ids_match_probes_and_hide_verdicts():
    manifest = json.loads(
        files("adae_conformance").joinpath("revocation_epoch_chain_v1.json").read_text(encoding="utf-8")
    )
    probes = build_revocation_epoch_chain_probes()
    assert [case["id"] for case in manifest["cases"]] == [probe.case_id for probe in probes]
    assert all("expected_decision" not in probe.request for probe in probes)
    assert all("expected" not in probe.request for probe in probes)
