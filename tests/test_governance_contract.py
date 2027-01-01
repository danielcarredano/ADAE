"""Check the desired rules against actual PR workflow names and protection boundaries."""
import json
from pathlib import Path

import yaml

GITHUB = Path(__file__).resolve().parents[1] / ".github"


def desired(name):
    document = json.loads((GITHUB / "rulesets" / (name + ".json")).read_text())
    assert document["enforcement"] == "active"
    return document, {rule["type"]: rule.get("parameters", {}) for rule in document["rules"]}


def test_every_required_check_has_a_matching_main_pull_request_job():
    document, rules = desired("main-branch")
    assert document["target"] == "branch"
    assert document["conditions"]["ref_name"] == {"include": ["refs/heads/main"], "exclude": []}
    assert not document["bypass_actors"]
    assert rules["pull_request"]["required_approving_review_count"] >= 1
    assert rules["pull_request"]["require_last_push_approval"]
    assert rules["pull_request"]["dismiss_stale_reviews_on_push"]
    assert "commit_message_pattern" in rules
    assert rules["required_status_checks"]["strict_required_status_checks_policy"]
    checks = rules["required_status_checks"]["required_status_checks"]
    assert all(c["integration_id"] == 15368 for c in checks)
    required = {c["context"] for c in checks}
    assert len(required) == len(checks) == 15
    emitted = set()
    for file in ("ci.yml", "codeql.yml", "conformance.yml"):
        wf = yaml.load((GITHUB / "workflows" / file).read_text(), Loader=yaml.BaseLoader)
        assert "main" in wf["on"]["pull_request"]["branches"]
        for key, job in wf["jobs"].items():
            name = job.get("name", key)
            matrix = job.get("strategy", {}).get("matrix", {})
            if "proof" in matrix:
                emitted.update(name.replace("${{ matrix.proof }}", p) for p in matrix["proof"])
            elif "include" in matrix:
                emitted.update(name.replace("${{ matrix.language }}", i["language"]) for i in matrix["include"])
            else:
                emitted.add(name)
    assert required <= emitted, required - emitted
    assert {"test", "conformance", "dependency-review", "pip-audit", "govulncheck"} <= required


def test_tag_creation_exception_does_not_grant_updates_or_deletion():
    guard, protections = desired("release-tags")
    creation, permissions = desired("release-tag-creation")
    for doc in (guard, creation):
        assert doc["target"] == "tag"
        assert doc["conditions"]["ref_name"] == {"include": ["refs/tags/v*"], "exclude": []}
    assert not guard["bypass_actors"]
    assert {"update", "deletion", "non_fast_forward"} <= protections.keys()
    assert set(permissions) == {"creation"}
    assert len(creation["bypass_actors"]) == 1
    assert creation["bypass_actors"][0]["actor_type"] == "User"
