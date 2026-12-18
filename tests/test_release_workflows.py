"""Ensure the checked-in controls are wired to pull requests and publication."""
import json
from pathlib import Path

import yaml

GITHUB = Path(__file__).resolve().parents[1] / ".github"


def workflow(name):
    return yaml.load((GITHUB / "workflows" / name).read_text(), Loader=yaml.BaseLoader)


def test_required_security_checks_run_on_main_pull_requests():
    rules = json.loads((GITHUB / "rulesets/main-branch.json").read_text())["rules"]
    checks = next(r for r in rules if r["type"] == "required_status_checks")
    required = {c["context"] for c in checks["parameters"]["required_status_checks"]}
    ci = workflow("ci.yml")
    codeql = workflow("codeql.yml")
    for definition in (ci, codeql):
        assert "main" in definition["on"]["pull_request"]["branches"]
    scan = ci["jobs"]["govulncheck"]
    assert any(s.get("run") == "govulncheck -test ./..." for s in scan["steps"])
    analysis = codeql["jobs"]["analyze"]
    contexts = {scan["name"]}
    for row in analysis["strategy"]["matrix"]["include"]:
        contexts.add(analysis["name"].replace("${{ matrix.language }}", row["language"]))
    expected = {"govulncheck", "Analyze (python)", "Analyze (go)", "Analyze (javascript-typescript)"}
    assert expected <= required
    assert expected <= contexts


def test_release_verification_precedes_build_and_publication():
    jobs = workflow("release-hardened.yml")["jobs"]
    steps = jobs["build"]["steps"]
    verify = next(s for s in steps if s.get("id") == "verify")
    assert 'sh scripts/verify_release_tag.sh "$GITHUB_REF_NAME"' in verify["run"]
    for var in ("ADAE_RELEASE_SIGNING_IDENTITY", "ADAE_RELEASE_SIGNING_OIDC_ISSUER"):
        assert verify["env"][var] == "${{ vars." + var + " }}"
    build = next(s for s in steps if "python -m build" in s.get("run", ""))
    assert steps.index(verify) < steps.index(build)
    publisher = next(job for job in jobs.values() if job["permissions"]["contents"] == "write")
    assert "build" in publisher["needs"]
    gate, publish = publisher["steps"][-2:]
    assert "git fetch --no-tags origin refs/heads/main" in gate["run"]
    assert '="$VERIFIED_TAG"' in gate["run"].replace(" ", "")
    assert "gh release create" in publish["run"]
