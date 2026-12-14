from __future__ import annotations

import json
from importlib.metadata import version
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pytest

from tools.security_engineer_eval import (
    build_benchmark_identity,
    build_evaluation_summary,
    build_primary_verification_env,
    main,
    parse_compose_dsn,
    redact_output,
    validate_compose_database_urls,
)

TEST_DSN = "postgresql://postgres:local-evaluation-only@postgres:5432/adae_eval"
BASE_DSN = "postgresql://postgres:local-evaluation-only@postgres:5432/postgres"


def test_parse_compose_dsn_accepts_only_the_requested_database() -> None:
    parsed = parse_compose_dsn(TEST_DSN, expected_database="adae_eval")

    assert parsed.scheme == "postgresql"
    assert parsed.hostname == "postgres"
    assert parsed.port == 5432
    assert parsed.username == "postgres"
    assert parsed.password == "local-evaluation-only"
    assert parsed.path == "/adae_eval"


@pytest.mark.parametrize(
    "dsn",
    [
        "postgresql://postgres:pw@production-db.example:5432/adae_eval",
        "postgresql://postgres:pw@postgres:5432/customer",
        "postgresql://app:pw@postgres:5432/adae_eval",
        "postgresql://postgres@postgres:5432/adae_eval",
        "postgresql://postgres:pw@postgres:5432/adae_eval?sslmode=disable",
        "postgresql://postgres:pw@postgres:5432/adae_eval#fragment",
        "https://postgres:pw@postgres:5432/adae_eval",
    ],
)
def test_parse_compose_dsn_rejects_non_disposable_targets(dsn: str) -> None:
    with pytest.raises(ValueError):
        parse_compose_dsn(dsn, expected_database="adae_eval")


def test_validate_compose_database_urls_requires_distinct_test_and_admin_databases() -> None:
    test, base = validate_compose_database_urls(TEST_DSN, BASE_DSN)

    assert test.path == "/adae_eval"
    assert base.path == "/postgres"

    with pytest.raises(ValueError, match="base"):
        validate_compose_database_urls(TEST_DSN, TEST_DSN)


def test_evaluation_summary_hashes_artifacts_without_serializing_credentials(tmp_path: Path) -> None:
    artifact = tmp_path / "redteam-report.json"
    artifact.write_text('{"control_passed": true, "blocked": 16}\n', encoding="utf-8")
    summary_path = tmp_path / "evaluation-summary.json"

    summary = build_evaluation_summary(
        git_commit="abc123",
        postgres_version_num=170012,
        status="passed",
        stages=[{"name": "red-team", "status": "passed"}],
        artifacts=[artifact],
        started_at="2026-12-02T12:00:00+00:00",
        finished_at="2026-12-02T12:01:00+00:00",
    )
    summary_path.write_text(json.dumps(summary, sort_keys=True), encoding="utf-8")
    serialized = summary_path.read_text(encoding="utf-8")

    assert summary["schema_version"] == "adae.security-engineer-evaluation/1"
    assert summary["status"] == "passed"
    assert summary["postgres_version_num"] == 170012
    assert summary["artifacts"][0]["path"] == "redteam-report.json"
    assert summary["artifacts"][0]["sha256"]
    assert "local-evaluation-only" not in serialized
    assert "postgresql://" not in serialized


def test_main_rejects_remote_database_urls_before_connecting(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv(
        "ADA_TEST_DATABASE_URL",
        "postgresql://postgres:secret@customer-db.example:5432/adae_eval",
    )
    monkeypatch.setenv(
        "ADA_TEST_BASE_DATABASE_URL",
        "postgresql://postgres:secret@customer-db.example:5432/postgres",
    )

    assert main(["--report-dir", str(tmp_path)]) == 1
    summary = json.loads((tmp_path / "evaluation-summary.json").read_text(encoding="utf-8"))

    assert summary["status"] == "failed"
    assert "customer-db.example" not in json.dumps(summary)
    assert "secret" not in json.dumps(summary)


def test_redact_output_removes_database_passwords_from_logs() -> None:
    redacted = redact_output(
        "connecting to postgresql://postgres:real-password@postgres:5432/adae_eval"
    )

    assert "real-password" not in redacted
    assert "[REDACTED]" in redacted


def test_compose_evaluator_database_is_private_ephemeral_and_unpublished() -> None:
    compose = (ROOT / "compose.security-eval.yml").read_text(encoding="utf-8")
    assert "image: postgres:17.12" in compose
    assert "tmpfs:" in compose
    assert "networks: [evaluation]" in compose
    assert "evaluation:\n    internal: true" in compose
    assert "POSTGRES_PASSWORD: \"${ADAE_EVAL_POSTGRES_PASSWORD:-local-demo-only}" in compose
    assert "cap_drop: [ALL]" in compose
    assert 'security_opt: ["no-new-privileges:true"]' in compose
    assert "read_only: true" in compose
    assert "- /tmp:rw,nosuid,nodev,exec,size=1g" in compose
    assert "postgres:17.12@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9" in compose
    dockerfile = (ROOT / "Dockerfile.security-eval").read_text(encoding="utf-8")
    assert "python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64" in dockerfile
    assert "git=1:2.39.5-0+deb12u3" in dockerfile
    assert "git --version" in dockerfile
    assert "ports:" not in compose.split("  postgres:", 1)[1].split("  evaluator:", 1)[0]
    assert "volumes:" not in compose.split("  postgres:", 1)[1].split("  evaluator:", 1)[0]


def test_demo_compose_profile_has_a_safe_local_password_fallback() -> None:
    compose = (ROOT / "compose.security-eval.yml").read_text(encoding="utf-8")
    assert "ADAE_EVAL_POSTGRES_PASSWORD:-local-demo-only" in compose
    runner = (ROOT / "scripts" / "evaluate_security_engineers.sh").read_text(encoding="utf-8")
    assert 'ADAE_EVAL_POSTGRES_PASSWORD="$(python3 -c' in runner


def test_compose_demo_publishes_only_on_loopback_and_is_separate_profile() -> None:
    compose = (ROOT / "compose.security-eval.yml").read_text(encoding="utf-8")
    demo = compose.split("  demo:", 1)[1].split("networks:", 1)[0]
    assert "profiles: [demo]" in demo
    assert '"127.0.0.1:8765:8765"' in demo
    assert "8765:8765" in demo


def test_ci_validates_evaluator_compose_and_shell_contract() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "Validate self-hosted security-engineer evaluator" in workflow
    assert "compose.security-eval.yml --profile evaluate config --quiet" in workflow
    assert "bash -n scripts/evaluate_security_engineers.sh" in workflow
    assert "pytest -q tests/test_security_engineer_eval.py" in workflow


def test_primary_verification_uses_only_the_default_database_and_skips_schema_only_suites() -> None:
    source = {
        "ADA_TEST_DATABASE_URL": TEST_DSN,
        "ADA_TEST_BASE_DATABASE_URL": BASE_DSN,
        "ADA_TEST_SCHEMA_DSN": "postgresql://postgres:pw@postgres:5432/adae_schema",
        "ADAE_BENCHMARK_REPETITIONS": "3",
    }

    env = build_primary_verification_env(source)

    assert env["ADA_TEST_DATABASE_URL"] == TEST_DSN
    assert "ADA_TEST_BASE_DATABASE_URL" not in env
    assert "ADA_TEST_SCHEMA_DSN" not in env
    assert env["ADAE_BENCHMARK_REPETITIONS"] == "3"


def test_evaluator_runtime_caches_are_redirected_to_writable_tmp() -> None:
    dockerfile = (ROOT / "Dockerfile.security-eval").read_text(encoding="utf-8")
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert "PYTHONPYCACHEPREFIX=/tmp/pycache" in dockerfile
    assert 'PYTEST_ADDOPTS="-p no:cacheprovider"' in dockerfile
    assert "HYPOTHESIS_STORAGE_DIRECTORY=/tmp/hypothesis" in dockerfile
    assert "TMPDIR=/tmp" in dockerfile
    assert "RUFF_CACHE_DIR=/tmp/ruff-cache" in dockerfile
    assert "mkdir -p /tmp/pycache /tmp/hypothesis /tmp/ruff-cache" in dockerfile
    assert "chown -R 10001:10001 /tmp/pycache /tmp/hypothesis /tmp/ruff-cache" in dockerfile
    assert ".hypothesis" in dockerignore


def test_demo_build_uses_a_full_context_image_with_demo_entrypoint() -> None:
    compose = (ROOT / "compose.security-eval.yml").read_text(encoding="utf-8")
    demo = compose.split("  demo:", 1)[1].split("networks:", 1)[0]
    dockerfile = (ROOT / "Dockerfile.demo").read_text(encoding="utf-8")
    assert "dockerfile: Dockerfile.demo" in demo
    assert 'entrypoint: ["adae-demo"]' in demo
    assert "COPY . /app" in dockerfile
    assert 'CMD ["adae-demo"]' in dockerfile
    assert "conformance/PROFILE.md" not in dockerfile  # full source tree is copied, not cherry-picked


def test_host_runner_replaces_only_its_generated_report_directory_and_cleans_up_on_signals() -> None:
    runner = (ROOT / "scripts" / "evaluate_security_engineers.sh").read_text(encoding="utf-8")
    assert 'rm -rf "$ROOT/build/security-engineer-eval"' in runner
    assert "trap cleanup EXIT" in runner
    assert "trap 'exit 130' INT" in runner
    assert "trap 'exit 143' TERM" in runner


def test_host_runner_uses_an_unprivileged_fallback_when_invoked_as_root() -> None:
    runner = (ROOT / "scripts" / "evaluate_security_engineers.sh").read_text(encoding="utf-8")
    assert 'if [[ "$HOST_UID" -eq 0 ]]' in runner
    assert 'ADAE_EVAL_UID=10001' in runner
    assert 'chown -R 10001:10001' in runner


def test_docker_context_includes_only_repository_policy_files_needed_by_repository_tests() -> None:
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")

    assert "!.github/workflows/ci.yml" in dockerignore
    assert "!.github/workflows/codeql.yml" in dockerignore
    assert "!.github/workflows/release-hardened.yml" in dockerignore
    assert "!.github/workflows/release.yml" in dockerignore
    assert "!.github/rulesets/" in dockerignore
    assert "!.github/rulesets/**" in dockerignore
    assert "!.github/CODEOWNERS" in dockerignore


def test_benchmark_identity_matches_the_installed_package_version() -> None:
    package_version, label = build_benchmark_identity()

    assert package_version == version("agent-delegation-attestation-ledger")
    assert label == f"ADAE {package_version} reference implementation"
