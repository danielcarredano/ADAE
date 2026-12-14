"""Behavioral tests for the governance activation reviewer preflight."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "apply_github_governance.sh"
OWNER = {"login": "danielcarredano", "permissions": {"push": True, "maintain": True, "admin": True}}
REVIEWER = {"login": "trusted-reviewer", "permissions": {"push": True, "maintain": False, "admin": False}}


def _git(cwd: Path, *args: str) -> None:
    result = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr


def _collaborators(case: str) -> list[dict[str, object]]:
    if case == "missing":
        return [OWNER]
    if case == "read_only":
        return [OWNER, {"login": "trusted-reviewer", "permissions": {"push": False, "maintain": False, "admin": False}}]
    if case == "admin":
        return [OWNER, {"login": "trusted-reviewer", "permissions": {"push": True, "maintain": False, "admin": True}}]
    if case == "additional_writer":
        return [OWNER, REVIEWER, {"login": "extra-writer", "permissions": {"push": True, "maintain": False, "admin": False}}]
    if case == "valid":
        return [OWNER, REVIEWER]
    raise AssertionError(case)


def _run_preflight(tmp_path: Path, case: str) -> subprocess.CompletedProcess[str]:
    if shutil.which("jq") is None:
        pytest.skip("jq is required to exercise the governance activation script")
    work = tmp_path / "repo"
    work.mkdir()
    shutil.copytree(ROOT / ".github" / "rulesets", work / ".github" / "rulesets")
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True)
    _git(work, "init", "--initial-branch=main")
    _git(work, "config", "user.name", "ADAE test")
    _git(work, "config", "user.email", "test@example.invalid")
    (work / "README.md").write_text("test fixture\n", encoding="utf-8")
    _git(work, "add", "README.md", ".github/rulesets")
    _git(work, "commit", "-m", "fixture")
    _git(work, "remote", "add", "origin", str(remote))
    _git(work, "push", "-u", "origin", "main")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    mutation_log = tmp_path / "mutations.log"
    scenario = tmp_path / "collaborators.json"
    scenario.write_text(json.dumps(_collaborators(case)), encoding="utf-8")
    gh = bin_dir / "gh"
    gh.write_text(
        """#!/usr/bin/env bash
set -eu
if [[ "$1" == "auth" && "$2" == "status" ]]; then exit 0; fi
if [[ "$1" == "api" ]]; then
  shift
  previous=""
  for arg in "$@"; do
    if [[ "$previous" == "--method" && "$arg" =~ ^(PUT|POST|PATCH|DELETE)$ ]]; then
      echo "$arg" >>"$ADAE_MUTATION_LOG"
    fi
    case "$arg" in
      --method=PUT|--method=POST|--method=PATCH|--method=DELETE) echo "$arg" >>"$ADAE_MUTATION_LOG" ;;
    esac
    previous="$arg"
  done
  if [[ "$1" == "repos/danielcarredano/ADAE" ]]; then
    printf 'true\\n'
    exit 0
  fi
  if [[ "$1" == "repos/danielcarredano/ADAE/collaborators?affiliation=all&per_page=100" ]]; then
    cat "$ADAE_COLLABORATORS"
    exit 0
  fi
  if [[ "$1" == "repos/danielcarredano/ADAE/rulesets?per_page=100" ]]; then
    echo "STOP_AFTER_REVIEWER_PREFLIGHT" >&2
    exit 99
  fi
fi
echo "Unexpected gh invocation: $*" >&2
exit 98
""",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    env = os.environ.copy()
    env.update(
        {
            "PATH": f"{bin_dir}{os.pathsep}{env['PATH']}",
            "ADAE_INDEPENDENT_REVIEWER_LOGIN": "trusted-reviewer",
            "ADAE_COLLABORATORS": str(scenario),
            "ADAE_MUTATION_LOG": str(mutation_log),
        }
    )
    return subprocess.run(
        ["bash", str(SCRIPT)],
        cwd=work,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )


@pytest.mark.parametrize("case", ["missing", "read_only", "admin", "additional_writer"])
def test_rejected_reviewer_or_extra_writer_fails_before_remote_mutation(tmp_path: Path, case: str) -> None:
    result = _run_preflight(tmp_path, case)
    assert result.returncode != 0
    assert "STOP_AFTER_REVIEWER_PREFLIGHT" not in result.stderr
    assert not (tmp_path / "mutations.log").exists()


def test_exact_write_reviewer_passes_preflight_before_any_remote_mutation(tmp_path: Path) -> None:
    result = _run_preflight(tmp_path, "valid")
    assert result.returncode == 99
    assert "STOP_AFTER_REVIEWER_PREFLIGHT" in result.stderr
    assert not (tmp_path / "mutations.log").exists()
