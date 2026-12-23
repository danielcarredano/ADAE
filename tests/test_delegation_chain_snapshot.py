# SPDX-License-Identifier: Apache-2.0
"""Check the committed delegation-chain v1 snapshot generated from ead4aea.

The snapshot lets another implementation read fixed inputs without running
ADAE code. This test checks each file against the manifest digest and runs
the reference verifier on it. It is alpha test data and not independently
reviewed.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

import pytest

from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    verify_delegation_chain,
)

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "interop/vectors/delegation-chain-v1/snapshot-ead4aea"
MANIFEST = json.loads((SNAPSHOT / "manifest.json").read_text(encoding="utf-8"))
CORPUS = json.loads(
    (ROOT / "src/adae_conformance/delegation_chain_v1.json").read_text(encoding="utf-8")
)
CHECKS = json.loads(
    (ROOT / "src/adae_conformance/delegation_chain_v1_checks.json").read_text(encoding="utf-8")
)
SUBSTITUTED = "0" * 64


def _load(entry: dict) -> dict:
    return json.loads((SNAPSHOT / entry["file"]).read_text(encoding="utf-8"))


def _verify(request_input: dict) -> str | None:
    data = json.loads(json.dumps(request_input))
    data["now"] = datetime.fromisoformat(data["now"])
    try:
        verify_delegation_chain(data.pop("chain"), **data)
    except DelegationChainError as exc:
        return str(exc)
    return None


def test_snapshot_has_exactly_the_29_corpus_vectors() -> None:
    assert MANIFEST["generator_commit"].startswith("ead4aea")
    assert MANIFEST["vector_count"] == 29
    ids = [entry["case_id"] for entry in MANIFEST["files"]]
    assert ids == [case["id"] for case in CORPUS["cases"]]
    on_disk = sorted(path.name for path in (SNAPSHOT / "vectors").glob("*.json"))
    assert on_disk == sorted(f"{case_id}.json" for case_id in ids)


def test_every_file_matches_its_manifest_digest() -> None:
    for entry in MANIFEST["files"]:
        data = (SNAPSHOT / entry["file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry["sha256"], entry["case_id"]


def test_no_private_key_is_committed() -> None:
    for entry in MANIFEST["files"]:
        vector = _load(entry)
        for envelope in vector["request"]["input"]["chain"]:
            jwk = envelope["payload"]["delegatee_signing_key"]
            if entry["case_id"] == "DEL-027" and envelope["payload"]["id"] == "node-1":
                # The vector itself is a placeholder "d" that the verifier must refuse.
                assert jwk["d"] == "not-a-real-private-key"
                continue
            assert "d" not in jwk, entry["case_id"]
        for jwk in vector["request"]["input"]["trusted_root_keys"].values():
            assert "d" not in jwk, entry["case_id"]


def test_untouched_hops_link_to_their_parent() -> None:
    for entry in MANIFEST["files"]:
        chain = _load(entry)["request"]["input"]["chain"]
        for index in range(1, len(chain)):
            parent_digest = chain[index]["payload"]["parent_digest"]
            if parent_digest == SUBSTITUTED:
                continue
            assert parent_digest == delegation_digest(chain[index - 1]), (entry["case_id"], index)


@pytest.mark.parametrize("entry", MANIFEST["files"], ids=lambda entry: entry["case_id"])
def test_reference_verifier_reads_the_snapshot_as_published(entry: dict) -> None:
    vector = _load(entry)
    reason = _verify(vector["request"]["input"])
    expected = {case["id"]: case for case in CHECKS["cases"]}[entry["case_id"]]
    if vector["expected_decision"] == "accept":
        assert expected["valid"] is True
        assert reason is None
    else:
        assert expected["valid"] is False
        assert reason is not None
