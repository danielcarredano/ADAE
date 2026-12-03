from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_project_is_declared_under_apache_20_with_license_files():
    with (ROOT / "pyproject.toml").open("rb") as stream:
        project = tomllib.load(stream)["project"]
    assert project["version"] == "0.21.0"
    assert project["license"] == "Apache-2.0"
    assert project["license-files"] == ["LICENSE", "NOTICE"]
    assert "Apache License" in (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License, Version 2.0" in (ROOT / "NOTICE").read_text(encoding="utf-8")


def test_dual_layer_profile_documents_security_boundaries_and_known_limits():
    profile = (ROOT / "docs/protocol-profile-adae-021-v1.md").read_text(encoding="utf-8")
    for required in (
        "ADAE 0.21 Dual-Layer Attestation",
        "MAX_CHAIN_LENGTH",
        "ada_accept_action_v4",
        "Cascading revocation",
        "five-second",
        "witness quorum",
        "COSE_Sign",
        "58 vectors",
        "16 registered adversarial scenarios",
        "not a security certification",
    ):
        assert required.casefold() in profile.casefold()


def test_published_conformance_manifest_matches_committed_vectors():
    completed = subprocess.run(
        [sys.executable, "tools/check_021_conformance_manifest.py"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    manifest = json.loads((ROOT / "conformance/manifest.json").read_text(encoding="utf-8"))
    assert manifest["profile"] == "adae-conformance-corpus/1"
    assert manifest["vector_count"] == 58
    assert len(manifest["suite_counts"]) == 7
