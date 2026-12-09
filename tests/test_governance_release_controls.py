import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_supported_python_floor_matches_tarfile_data_filter_requirement() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["requires-python"] == ">=3.11.4"


def test_make_install_includes_spiffe_workload_api_test_dependencies() -> None:
    makefile = (ROOT / "Makefile").read_text()
    extras = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["optional-dependencies"]
    assert "grpcio==1.86.0" in extras["spire"]
    assert '".[test,spire,host]"' in makefile
    assert any(item.startswith("anycorn==") for item in extras["host"])


def test_codeql_covers_every_maintained_implementation_language() -> None:
    workflow = (ROOT / ".github/workflows/codeql.yml").read_text()
    for language in ("python", "go", "javascript-typescript"):
        assert language in workflow
    assert "language: javascript-typescript\n            build-mode: none" in workflow
    assert "${{ matrix.language }}" in workflow


def test_go_vulnerability_scan_runs_in_ci() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "govulncheck -test ./..." in workflow
    assert 'go-version: "1.26.11"' in workflow


def test_release_workflow_requires_a_verified_signed_tag_on_main() -> None:
    workflow = (ROOT / ".github/workflows/release.yml").read_text()
    assert "git/ref/tags/${GITHUB_REF_NAME}" in workflow
    assert ".verification.verified" in workflow
    assert ".verification.reason" in workflow
    assert 'git rev-parse origin/main' in workflow
    assert '"$target_sha" != "$main_sha"' in workflow
    assert "fetch-depth: 0" in workflow
    guide = (ROOT / "RELEASING.md").read_text()
    assert "tag targets that are not the current `main` tip" in guide


def test_main_ruleset_requires_independent_review_checks_and_dco() -> None:
    rules = json.loads((ROOT / ".github/rulesets/main-branch.json").read_text())
    assert rules["target"] == "branch"
    assert rules["conditions"]["ref_name"]["include"] == ["refs/heads/main"]
    assert rules["bypass_actors"] == []
    rule_types = {rule["type"] for rule in rules["rules"]}
    assert {"pull_request", "required_status_checks", "code_scanning", "commit_message_pattern"} <= rule_types
    pull_request = next(rule for rule in rules["rules"] if rule["type"] == "pull_request")["parameters"]
    assert pull_request["required_approving_review_count"] == 1
    assert pull_request["require_last_push_approval"] is True
    assert pull_request["dismiss_stale_reviews_on_push"] is True
    assert pull_request["required_review_thread_resolution"] is True
    checks = {item["context"] for item in next(rule for rule in rules["rules"] if rule["type"] == "required_status_checks")["parameters"]["required_status_checks"]}
    assert {"test", "pip-audit", "quickstart", "delegation-walkthrough", "proof-pack", "Ledger proof (depth)", "conformance", "Analyze (python)", "Analyze (go)", "Analyze (javascript-typescript)"} <= checks


def test_release_tag_ruleset_prevents_tag_rewrite_or_deletion() -> None:
    rules = json.loads((ROOT / ".github/rulesets/release-tags.json").read_text())
    assert rules["target"] == "tag"
    assert rules["conditions"]["ref_name"]["include"] == ["refs/tags/v*"]
    assert rules["bypass_actors"] == []
    assert {rule["type"] for rule in rules["rules"]} >= {"update", "deletion"}


def test_dco_pattern_requires_a_final_trailer_block() -> None:
    rules = json.loads((ROOT / ".github/rulesets/main-branch.json").read_text())
    dco = next(rule for rule in rules["rules"] if rule["type"] == "commit_message_pattern")
    pattern = re.compile(dco["parameters"]["pattern"].replace(r"\z", r"\Z"))
    assert pattern.fullmatch("Subject\n\nBody\n\nSigned-off-by: Ada Lovelace <ada@example.com>")
    assert pattern.fullmatch("Subject\n\nBody\n\nSigned-off-by: Ada Lovelace <ada@example.com>\n")
    assert pattern.fullmatch(
        "Subject\n\nBody\n\nCo-authored-by: Grace Hopper <grace@example.com>\n"
        "Signed-off-by: Ada Lovelace <ada@example.com>\n"
    )
    assert not pattern.fullmatch("Subject\n\nBody mentions Signed-off-by: Ada Lovelace <ada@example.com>")
    assert not pattern.fullmatch("Subject\n\nSigned-off-by: Ada Lovelace <ada@example.com>\n\nExtra body")
    assert not pattern.fullmatch("Subject\n\nBody\nSigned-off-by: Ada Lovelace <ada@example.com>")
    assert not pattern.fullmatch("Subject\n\nBody\n\nSigned-off-by: Ada Lovelace <ada@example.com>\n\n")


def test_admin_script_applies_rulesets_signoff_and_immutable_releases() -> None:
    script = (ROOT / "scripts/apply_github_governance.sh").read_text()
    assert "gh auth status" in script
    assert "web_commit_signoff_required=true" in script
    assert "immutable-releases" in script
    assert "rulesets" in script
    assert "ADAEe" in script
    assert 'repos/${repo}/rulesets/${main_applied_id}' in script
    assert 'repos/${repo}/rulesets/${tag_applied_id}' in script
    assert 'Both ADAE Main Governance and legacy ADAEe exist' in script
    assert 'trap finish EXIT' in script
    assert 'record_activation_step()' in script
    assert 'activation-journal.txt' in script
    assert 'adae-governance-recovery' in script
    assert 'recovery_dir' in script
    assert 'Retaining governance activation lock:' in script
    assert 'Governance policies were verified, but local lock cleanup failed' in script
    assert 'Existing recovery record:' in script
    assert 'Confirm no activation process is running' in script
    assert 'No automatic remote rollback was attempted' in script
    assert 'normalize_ruleset_policy()' in script
    assert "'.id == $id' <<<\"$main_ruleset\"" in script
    assert "'.id == $id' <<<\"$tag_ruleset\"" in script
    assert 'main_id' in script and 'main_applied_id' in script
    assert 'tag_id' in script and 'tag_applied_id' in script
    assert 'does not exactly match .github/rulesets/main-branch.json' in script
    assert 'does not exactly match .github/rulesets/release-tags.json' in script
    assert 'remote_write_started=false' in script
    assert 'remote_write_started=true' in script
    assert 'This invocation performed no remote writes; any prior recovery state remains unchanged' in script
    assert 'Recovery snapshots and write-ahead journal retained at:' in script
    assert 'main_applied_id' in script
    assert 'tag_applied_id' in script
    assert 'rollback()' not in script
    assert 'ruleset_matches_policy()' not in script
    assert 'gh api --method DELETE "repos/${repo}/rulesets/' not in script
    assert 'gh api --method DELETE "repos/${repo}/immutable-releases"' not in script
    assert 'adae-governance-activation.lock' in script
    assert 'Another governance activation or unreconciled stale lock exists' in script
    assert 'Local governance lock ownership or recovery path changed' in script
    assert 'gh api --method DELETE \"repos/${repo}/immutable-releases\"' not in script
    assert 'web_commit_signoff_required=${signoff_before}' not in script
    guide = (ROOT / "RELEASING.md").read_text()
    assert "not a repository-wide lock" in guide
    assert "only one activation runs at a time" in guide
    assert "never disabled automatically" in guide
    assert "no automatic remote" in guide
    assert "write-ahead journal" in guide
    assert "recovery_dir" in guide
    assert "Keep the recovery directory as incident evidence" in guide



def test_audit_summary_identifies_this_repository_and_current_baseline() -> None:
    summary = json.loads((ROOT / "docs/security/audit-summary.json").read_text())
    assert summary["schema_version"] == "1.0"
    assert summary["repository"] == "shshhsdans-alt/ADAE"
    assert summary["branch"] == "main"
    assert len(summary["commit"]) == 64
    assert summary["findings"]
    assert summary["limitations"]
    ids = [finding["id"] for finding in summary["findings"]]
    assert len(ids) == len(set(ids))
    for finding in summary["findings"]:
        assert {"id", "severity", "status", "component", "evidence", "remediation", "residual_risk"} <= finding.keys()
        assert finding["severity"] in {"critical", "high", "medium", "low", "info"}
