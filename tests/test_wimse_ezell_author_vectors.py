# SPDX-License-Identifier: Apache-2.0
"""Interop vectors for three questions answered by the author of
draft-ezell-wimse-delegation-interop-profile-01 (correspondence 2026-12-22).

The vectors record the draft -01 outcome, the author-clarified outcome and
ADAE's current result. These tests check that the committed files are
reproducible and that ADAE still gives the recorded result for every
applicable input.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VECTOR_DIR = ROOT / "interop/vectors/wimse-ezell-01"
_SPEC = importlib.util.spec_from_file_location(
    "generate_wimse_ezell_author_vectors", ROOT / "scripts/generate_wimse_ezell_author_vectors.py"
)
assert _SPEC and _SPEC.loader
GEN = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(GEN)

FILES = {name: json.loads((VECTOR_DIR / name).read_text(encoding="utf-8")) for name in GEN.FILES}
VECTORS = [vector for data in FILES.values() for vector in data["vectors"]]


def _adae_cases(vector: dict) -> list[dict]:
    adae = vector["adae"]
    if not adae["applicable"]:
        return []
    return adae.get("cases", [adae])


def test_committed_files_match_the_generator():
    assert {path.name for path in VECTOR_DIR.glob("*.json")} == set(GEN.FILES)
    for name, text in GEN.render().items():
        assert (VECTOR_DIR / name).read_text(encoding="utf-8") == text, name


def test_every_vector_has_the_three_outcomes():
    ids = [vector["id"] for vector in VECTORS]
    assert len(ids) == len(set(ids))
    for data in FILES.values():
        assert data["status"] == "informative"
        assert data["author_clarification"]["status"] == "author clarified, pending -02"
    for vector in VECTORS:
        assert vector["wimse_input"], vector["id"]
        assert vector["draft_01_expected"], vector["id"]
        assert vector["author_clarified_02_expected"], vector["id"]
        assert isinstance(vector["adae"]["applicable"], bool), vector["id"]
        if not vector["adae"]["applicable"]:
            assert vector["adae"]["status"].startswith(("not applicable", "different by design")), vector["id"]


@pytest.mark.parametrize(
    ("vector_id", "index"),
    [(vector["id"], i) for vector in VECTORS for i, _ in enumerate(_adae_cases(vector))],
)
def test_adae_actual_result_matches_recorded_result(vector_id: str, index: int):
    vector = next(item for item in VECTORS if item["id"] == vector_id)
    case = _adae_cases(vector)[index]
    assert GEN.run_adae(case["input"]) == case["result"]


def test_status_group_expectations():
    by_id = {vector["id"]: vector for vector in FILES["status-unknown-vs-revocation-stale.json"]["vectors"]}
    for vid in ("WEZ01-A-01", "WEZ01-A-02"):
        assert by_id[vid]["draft_01_expected"]["reason_code"] == "revocation_stale"
    for vid in ("WEZ01-A-03", "WEZ01-A-04", "WEZ01-A-05"):
        expected = by_id[vid]["author_clarified_02_expected"]
        reason = expected.get("reason_code") or by_id[vid]["draft_01_expected"]["reason_code"]
        assert reason == "status_unknown", vid
    # ADAE fails closed on every fault except the age == max boundary.
    assert by_id["WEZ01-A-02"]["adae"]["result"] == {"decision": "accept"}
    for vid in ("WEZ01-A-01", "WEZ01-A-03", "WEZ01-A-04", "WEZ01-A-05"):
        assert by_id[vid]["adae"]["result"]["decision"] == "reject", vid


def test_constraint_group_expectations():
    by_id = {vector["id"]: vector for vector in FILES["child-unrecognized-constraint-key.json"]["vectors"]}
    assert by_id["WEZ01-B-01"]["author_clarified_02_expected"]["reason_code"] == "scope_widened"
    assert by_id["WEZ01-B-01"]["author_clarified_02_expected"]["http_status"] == 403
    assert by_id["WEZ01-B-02"]["author_clarified_02_expected"]["reason_code"] == "unsupported_constraint"
    assert by_id["WEZ01-B-02"]["author_clarified_02_expected"]["http_status"] == 400
    assert by_id["WEZ01-B-03"]["adae"]["applicable"] is False
    for vid in ("WEZ01-B-01", "WEZ01-B-02"):
        for case in _adae_cases(by_id[vid]):
            assert case["result"]["decision"] == "reject", vid


def test_constraint_controls_accept_without_the_added_key():
    """The same inputs without the added key pass, so each rejection comes from the key."""
    narrowed = GEN._argument_input({"payment:create": {"amount_minor": {"constraint_type": "range", "min": 1, "max": 500}}})
    assert GEN.run_adae(narrowed) == {"decision": "accept"}
    assert GEN.run_adae(GEN._delegation_case_input({})) == {"decision": "accept"}


def test_subject_group_claims_no_adae_result():
    vectors = FILES["sub-mismatch.json"]["vectors"]
    for vector in vectors:
        assert vector["adae"]["applicable"] is False
        assert "expected_root_issuer" in vector["adae"]["status"]
    for vector in vectors[1:]:
        subs = [claims["sub"] for claims in vector["wimse_input"]["chain_claims"]]
        assert len(set(subs)) > 1, vector["id"]
        assert vector["draft_01_expected"]["reason_code"] == "grant_replayed"
        assert vector["author_clarified_02_expected"]["not_reason_code"] == "grant_replayed"
    control = [claims["sub"] for claims in vectors[0]["wimse_input"]["chain_claims"]]
    assert len(set(control)) == 1
