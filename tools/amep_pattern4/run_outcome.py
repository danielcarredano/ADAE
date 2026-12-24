# SPDX-License-Identifier: Apache-2.0
"""Run outcome_reader over the nine packets and compare with ADAE's expected readings.

Usage:
    python tools/amep_pattern4/run_outcome.py AMEP_REPO AMEP_SHA OUT_JSON

AMEP_REPO is a checkout of stafordtituss/amep. The expected readings are read
from interop/cosai-ws4-pattern4/adae-expected.json. Each packet and keys.json is
checked against the SHA-256 pinned there before it is read.

Alpha. One author run. Not independently reviewed.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from outcome_reader import read_outcome  # noqa: E402


def _pinned(repo: Path, entry: dict) -> bytes:
    data = (repo / entry["path"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise SystemExit(f"pinned SHA-256 differs for {entry['path']}")
    return data


def main(amep_repo: str, amep_sha: str, out_json: str) -> None:
    repo = Path(amep_repo)
    expected = json.loads((repo / "interop/cosai-ws4-pattern4/adae-expected.json").read_text())
    keys = json.loads(_pinned(repo, expected["pinned"]["keys"]))
    rows = []
    for case in expected["cases"]:
        packet = json.loads(_pinned(repo, case["packet"]))
        reading = read_outcome(packet, keys, "i-1")
        want = case["adae_completion"]
        rows.append(
            {
                "case_id": case["case_id"],
                "packet_sha256": case["packet"]["sha256"],
                "adae_completion": reading,
                "expected": {"adae": want["adae"], "record": want["record"]},
                "matches": reading["adae"] == want["adae"] and reading["record"] == want["record"],
            }
        )
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    result = {
        "suite": "cosai-ws4-pattern4",
        "amep_source": f"stafordtituss/amep@{amep_sha} interop/cosai-ws4-pattern4/",
        "expected_readings": "interop/cosai-ws4-pattern4/adae-expected.json (stafordtituss/amep f58692e)",
        "adae_reader_commit": commit,
        "reader": "tools/amep_pattern4/outcome_reader.py",
        "status": "alpha; one author run; not independently reviewed",
        "matched": sum(r["matches"] for r in rows),
        "cases": rows,
    }
    Path(out_json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:4])
