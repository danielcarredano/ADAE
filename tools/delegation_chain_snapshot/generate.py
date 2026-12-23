# SPDX-License-Identifier: Apache-2.0
"""Write one fixed snapshot of the delegation-chain v1 vectors.

The generator in adae_conformance.delegation_chain_v1 makes fresh keys and
uses the current time on every run. This script runs it once and writes the
29 requests as JSON files plus a manifest. Only public keys are written.

Usage (from a checkout of the generator commit):
    PYTHONPATH=src python tools/delegation_chain_snapshot/generate.py OUT_DIR COMMIT
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from adae_conformance.delegation_chain_v1 import build_delegation_chain_probes


def _dump(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _public_keys(request_input: dict) -> dict:
    keys = {"trusted_root_keys": request_input["trusted_root_keys"], "delegatee_signing_keys": []}
    for envelope in request_input["chain"]:
        jwk = dict(envelope["payload"]["delegatee_signing_key"])
        jwk.pop("d", None)
        keys["delegatee_signing_keys"].append({"delegation_id": envelope["payload"]["id"], "jwk": jwk})
    return keys


def main(out_dir: str, commit: str) -> None:
    generated_at = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    probes = build_delegation_chain_probes()
    if len(probes) != 29:
        raise SystemExit(f"expected 29 vectors, got {len(probes)}")
    out = Path(out_dir)
    (out / "vectors").mkdir(parents=True, exist_ok=False)
    entries = []
    for probe in probes:
        vector = {
            "case_id": probe.case_id,
            "suite_id": probe.suite_id,
            "title": probe.title,
            "category": probe.category,
            "severity": probe.severity,
            "requirement": probe.requirement,
            "expected_decision": probe.expected,
            "request": probe.request,
        }
        data = _dump(vector)
        name = f"vectors/{probe.case_id}.json"
        (out / name).write_bytes(data)
        entries.append(
            {
                "case_id": probe.case_id,
                "file": name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "expected_decision": probe.expected,
                "public_keys": _public_keys(probe.request["input"]),
            }
        )
    manifest = {
        "snapshot": "adae.delegation-chain.v1 snapshot",
        "suite_id": probes[0].suite_id,
        "generator": "src/adae_conformance/delegation_chain_v1.py",
        "generator_commit": commit,
        "generated_at_utc": generated_at,
        "vector_count": len(entries),
        "status": "alpha; not independently reviewed",
        "keys": "Ephemeral Ed25519 test keys made fresh for each vector. Private keys were discarded and are not committed.",
        "files": entries,
    }
    (out / "manifest.json").write_bytes(_dump(manifest))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
