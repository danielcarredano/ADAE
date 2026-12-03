# Security Engineer Self-Hosted Evaluation Kit — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add a clean-clone, one-command, self-hosted ADAE evaluation that exercises the real reference implementation, PostgreSQL migrations, conformance suites and adversarial harness without external accounts.

**Architecture:** Docker Compose runs an isolated PostgreSQL 17.12 service and an evaluator container on a private network; the database is ephemeral and unpublished. A separate optional profile exposes only the existing in-memory simulator on loopback. A Python orchestrator validates the Compose-only DSNs, runs all test stages and writes redacted machine-readable evidence.

**Tech Stack:** Python 3.12, pytest, psycopg, existing ADAE CLIs/scripts, Docker Compose, PostgreSQL 17.12, Ruff.

**Spec:** `docs/superpowers/specs/2026-12-02-security-engineer-evaluator-design.md`

## Global Constraints

- Keep package version `0.21.0`; the milestone number is not a package release.
- Use Python `>=3.11`; the evaluation container uses Python `3.12`.
- Use PostgreSQL `17.12` and only the Compose host/database pairs `postgres/adae_eval` and `postgres/postgres`.
- No database port is published; use an internal Compose network and tmpfs database storage.
- Host-side reports go to `build/security-engineer-eval/`; do not persist the PostgreSQL data directory.
- Never print database URLs, tokens, private keys, SVIDs or other credentials.
- Preserve the `adae-demo` local-simulation warning and bind the demo port to `127.0.0.1` only.
- Do not deploy Cloudflare Workers, apply hosted migrations, or contact commercial provider tenants.

## Review Focus

- Non-Compose, Supabase, cloud, remote or production database URL supplied by mistake: reject before connecting.
- PostgreSQL server version other than 17: fail before running migrations/tests.
- Failure during tests/red-team: persist logs and summary, return non-zero, and tear down the ephemeral Compose stack.
- Host report directory permissions: run the evaluator with the invoking host UID/GID.
- Existing stale evaluator artifacts: overwrite only the evaluator report directory, never source or user files outside it.

---

### Task 1: DSN validation and evaluation report primitives

**Files:**
- Create: `tools/security_engineer_eval.py`
- Test: `tests/test_security_engineer_eval.py`

**Interfaces:**
- Produces `parse_compose_dsn(value: str, expected_database: str) -> urllib.parse.SplitResult`.
- Produces `validate_compose_database_urls(test_dsn: str, base_dsn: str) -> tuple[SplitResult, SplitResult]`.
- Produces `sha256_file(path: pathlib.Path) -> str` and a summary writer that never serializes DSNs.

- [x] **Step 1: Write failing tests** for valid test/base DSNs; wrong host, wrong database, wrong user, missing password, unsupported scheme, query/fragment; report output contains artifact hashes but never connection URLs.
- [x] **Step 2: Run** `pytest -q tests/test_security_engineer_eval.py` and confirm the expected missing-function failures.
- [x] **Step 3: Implement** the pure DSN validation/report helpers in `tools/security_engineer_eval.py`.
- [x] **Step 4: Run** `pytest -q tests/test_security_engineer_eval.py` and confirm all cases pass.
- [x] **Step 5: Commit** `feat: add safe self-hosted evaluation primitives`.

### Task 2: Disposable evaluation orchestrator

**Files:**
- Modify: `tools/security_engineer_eval.py`
- Test: `tests/test_security_engineer_eval.py`

**Interfaces:**
- Produces `main(argv: list[str] | None = None) -> int`.
- Consumes `ADA_TEST_DATABASE_URL`, `ADA_TEST_BASE_DATABASE_URL`, `ADAE_SECURITY_EVAL_REPORT_DIR`, and `ADAE_GIT_COMMIT`.

- [x] **Step 1: Write failing tests** for missing DSNs, non-Compose DSN rejection, failed PostgreSQL version preflight, failure propagation and summary creation with sanitized environment metadata.
- [x] **Step 2: Run** the focused tests and verify expected failures.
- [x] **Step 3: Implement** stage execution, per-stage log files, PG 17 preflight, static/schema/vector checks, `scripts/run_verification.sh`, the fresh migrated-schema CI test group using `tests/supabase_layout.py`, and `adae-redteam --bootstrap`.
- [x] **Step 4: Run** focused tests and verify the summary includes red-team counts, profile/report paths, hashes, and limitations without credentials.
- [x] **Step 5: Commit** `feat: orchestrate isolated security engineer evaluation`.

### Task 3: Docker Compose evaluation environment

**Files:**
- Create: `Dockerfile.security-eval`
- Create: `compose.security-eval.yml`
- Create: `scripts/evaluate_security_engineers.sh`
- Test: `tests/test_security_engineer_eval.py`

**Interfaces:**
- Host command: `scripts/evaluate_security_engineers.sh`.
- Compose services: `postgres`, `evaluator`, optional `demo` under the `demo` profile.

- [x] **Step 1: Write failing contract tests** for evaluator service host binding, absence of PostgreSQL host port/volume, PostgreSQL version pin, private network, loopback-only demo port and host UID/GID propagation.
- [x] **Step 2: Run** the new tests to confirm they fail before Compose exists.
- [x] **Step 3: Implement** the evaluator image with `[test,host,spire]` extras and Ruff; the Compose profiles and `--abort-on-container-exit` host wrapper with guaranteed `down --volumes` cleanup.
- [x] **Step 4: Run** `docker compose -f compose.security-eval.yml --profile evaluate config --quiet`, `docker compose -f compose.security-eval.yml --profile demo config --quiet`, `bash -n scripts/evaluate_security_engineers.sh`, and the focused tests.
- [x] **Step 5: Commit** `feat: add disposable Docker Compose evaluation environment`.

### Task 4: Reviewer documentation and CI guard

**Files:**
- Create: `docs/security-engineer-evaluation.md`
- Modify: `README.md`
- Modify: `.github/workflows/ci.yml`
- Modify: `tests/test_security_engineer_eval.py` (only when adding specific documentation/CI contract assertions)

**Interfaces:**
- The guide provides clone, one-command evaluation, optional demo, report interpretation, external adapter usage, teardown and known limitations.

- [x] **Step 1: Write failing documentation/CI contract tests** for the one-command path, loopback-only simulator disclaimer, and CI Compose/shell validation step.
- [x] **Step 2: Run** those tests and confirm the expected failures.
- [x] **Step 3: Implement** the security-engineer guide, README quickstart link, and CI step that validates Compose configuration/shell and compiles the evaluator.
- [x] **Step 4: Run** focused tests and inspect the docs for claims that exceed tested behavior.
- [x] **Step 5: Commit** `docs: publish the self-hosted security evaluation guide`.

### Task 5: End-to-end clean-room verification

**Files:**
- No new production files; verification artifacts remain in ignored `build/`.

- [x] **Step 1: Run** `scripts/evaluate_security_engineers.sh` from the clean repository checkout.
- [x] **Step 2: Verify** PostgreSQL 17.12, full unit/integration/conformance runs, migrated-schema tests, red-team positive control and all-attack blocking; review all result counts.
- [x] **Step 3: Verify** `build/security-engineer-eval/evaluation-summary.json` and all referenced hashes/logs; confirm `docker compose ... down -v` removed the database and no PostgreSQL port/listener remains.
- [x] **Step 4: Run** the optional demo profile and verify the loopback UI shows the local-simulation notice; stop it and clean containers.
- [x] **Step 5: Run** `ruff check .`, `python -m compileall -q src tests scripts tools`, the full pytest suite and `docker compose config --quiet` one last time.
- [x] **Step 6: Commit** any final documentation/results-manifest corrections; do not commit runtime reports or secrets.
