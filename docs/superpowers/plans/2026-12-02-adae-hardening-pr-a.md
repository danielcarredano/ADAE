# ADAE Hardening PR A Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Close the confirmed cryptography dependency and Wrangler/Node CI defects, finish database privilege and index analysis, and publish verifiable security-audit evidence in a draft PR stacked on PR #9.

**Architecture:** Preserve the existing Python 3.11/PostgreSQL 17/Cloudflare Worker architecture. Harden the current manifests and CI workflow, extend the existing bootstrap security verifier instead of creating a parallel framework, and publish a source-backed findings ledger plus machine-readable summary. The work is isolated to a new branch based on PR #9 and will not modify production resources.

**Tech Stack:** Python 3.11, pytest, Ruff, PostgreSQL 17, Supabase-compatible roles, Node.js 22.23.5, npm lockfile v3, Wrangler 4.170.0, GitHub Actions, pip-audit 2.10.1.

**Spec:** `docs/superpowers/specs/2026-12-01-adae-audit-assurance-design.md`

## Global Constraints

- Python runtime requirement remains `>=3.11`.
- Cryptography candidate constraint is exactly `cryptography>=50.0.2,<51`; prove compatibility before merging.
- Wrangler remains pinned at `4.170.0` for this PR.
- CI Node runtime must be Node `22.23.5`, with the version sourced from a committed `.node-version` file.
- Worker dependencies must install from a committed `package-lock.json` using `npm ci`.
- PostgreSQL integration and bootstrap tests run against disposable PostgreSQL 17 databases.
- No production Supabase migration, DDL, write, branch merge, or destructive action.
- No production Cloudflare deploy, namespace, hostname, secret, or traffic change.
- Do not edit or reorder applied migration files or hosted migration history.
- Do not add/drop indexes solely to silence advisor output; require query-plan evidence and explicit disposition.
- Keep PR #8 and PR #9 unchanged, unmerged, and undeployed.
- PR A remains a draft targeting `milestone/distributed-trust-runtime-v1`.

## Review Focus

1. **A test environment may silently retain a vulnerable crypto version despite an updated manifest.** Pin the policy test to both the declared constraint and the installed `cryptography` runtime version; run the X.509/SPIFFE suite after installation.
2. **New database objects may inherit PUBLIC/API-role privileges even when current tables look safe.** Add explicit negative assertions for schema CREATE, future table/sequence default ACLs, function EXECUTE defaults, and API-role access.
3. **CI may work with a stale local npm tree while the clean runner fails.** Require `npm ci` from the committed lockfile and test using the exact Node version file.
4. **Security checks may be skipped when a database URL is absent.** Keep the unit-test skip behavior for local developer use, but add a hard CI precondition that `ADA_TEST_DATABASE_URL` exists and points to the PostgreSQL 17 CI service.
5. **Dependency scans can miss indirect vulnerabilities or fail without leaving evidence.** Run a pinned scanner against the installed CI environment, retain JSON output, and fail CI on findings rather than treating scanner execution failure as a clean result.

---

### Task 1: Enforce the cryptography security floor

**Files:**
- Modify: `pyproject.toml`
- Create: `tests/test_dependency_security_policy.py`
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Test reads the `[project].dependencies` array using `tomllib` and parses the cryptography requirement with `packaging.requirements.Requirement`.
- No runtime API changes are expected.

- [ ] **Step 1: Write the failing manifest/runtime policy tests**

Create `tests/test_dependency_security_policy.py` with:
- `test_cryptography_manifest_excludes_versions_below_50_0_2`: assert the manifest requirement name is `cryptography`, its specifier accepts `50.0.2`, and rejects `46.0.7`, `49.0.0`, and `51.0.0`.
- `test_installed_cryptography_version_satisfies_manifest`: use `importlib.metadata.version("cryptography")` and assert it satisfies the parsed manifest specifier.

- [ ] **Step 2: Run the new tests and confirm the old range fails**

Run: `python -m pytest tests/test_dependency_security_policy.py -q`

Expected: the manifest floor assertion fails against the current `>=45,<47` constraint.

- [ ] **Step 3: Update the direct dependency constraint**

Change only the cryptography line in `pyproject.toml` to `cryptography>=50.0.2,<51`. Do not upgrade unrelated direct dependencies in this task.

- [ ] **Step 4: Install the changed project and rerun the policy tests**

Run: `python -m pip install -e ".[test,host,spire]"`

Then run: `python -m pytest tests/test_dependency_security_policy.py -q`

Expected: both tests pass and the installed version falls within the declared range.

- [ ] **Step 5: Run certificate and signing regression tests**

Run: `python -m pytest tests/test_trust_crypto.py tests/test_x509_svid.py tests/test_x509_crl.py tests/test_x509_tls_rotation.py tests/test_x509_tls_rotation_stress.py tests/test_spiffe_x509_workload_api.py tests/test_spiffe_x509_outbound.py -q`

Expected: all selected tests pass with the resolved cryptography 50.x version.

- [ ] **Step 6: Commit the dependency fix**

```bash
git add pyproject.toml tests/test_dependency_security_policy.py
git commit -m "fix: require patched cryptography release"
```

### Task 2: Make the Cloudflare Worker toolchain reproducible

**Files:**
- Create: `.node-version`
- Create: `cloudflare/adae-trust-coordinator/package-lock.json`
- Modify: `.github/workflows/ci.yml`
- Create: `tests/test_worker_toolchain_policy.py`

**Interfaces:**
- `.node-version` is the single Node-version source; CI reads it through `actions/setup-node`'s `node-version-file`.
- npm package root remains `cloudflare/adae-trust-coordinator`; the pinned Wrangler dependency stays at `4.170.0`.

- [ ] **Step 1: Write a failing Worker toolchain policy test**

Create `tests/test_worker_toolchain_policy.py` with:
- `test_node_version_file_pins_the_ci_supported_runtime`: assert `.node-version` contains exactly `22.23.5`.
- `test_worker_manifest_and_lockfile_are_in_sync`: parse `package.json` and `package-lock.json`; assert lockfile version is 3, package names match, and locked Wrangler version is `4.170.0`.

- [ ] **Step 2: Run the test and confirm it fails before the fix**

Run: `python -m pytest tests/test_worker_toolchain_policy.py -q`

Expected: fail because the Node version file and package lock do not yet exist.

- [ ] **Step 3: Add the Node version file and generate the npm lockfile**

Write `.node-version` as `22.23.5`. From `cloudflare/adae-trust-coordinator`, run:
`npm install --package-lock-only --ignore-scripts --no-audit --no-fund`

Do not change the package's direct dependency versions as part of lockfile generation.

- [ ] **Step 4: Update GitHub Actions to use the pinned runtime and clean install**

In `.github/workflows/ci.yml`, change the setup-node step to `node-version-file: ".node-version"`. Replace `npm install --no-package-lock --no-audit --no-fund` with `npm ci --no-fund`. Keep installation rooted in `cloudflare/adae-trust-coordinator`.

- [ ] **Step 5: Run the policy test and validate a clean Worker install**

Run from repository root: `python -m pytest tests/test_worker_toolchain_policy.py -q`

Then run from `cloudflare/adae-trust-coordinator`:
`npm ci --no-fund`
`npm test`
`npx wrangler deploy --dry-run`

Expected: a clean lockfile install, all Worker tests pass, and Wrangler dry-run no longer fails for the Node-version mismatch.

- [ ] **Step 6: Commit the reproducible Worker toolchain**

```bash
git add .node-version cloudflare/adae-trust-coordinator/package-lock.json cloudflare/adae-trust-coordinator/package.json .github/workflows/ci.yml tests/test_worker_toolchain_policy.py
git commit -m "ci: pin supported node and lock worker dependencies"
```

### Task 3: Extend database least-privilege regression checks

**Files:**
- Modify: `tests/supabase_bootstrap_security_checks.sql`
- Modify: `tests/test_supabase_migration_mirror.py` only if a test contract needs to assert that applied source migration files remain unchanged
- Modify: `scripts/verify_supabase_bootstrap.sh` only if needed to expose a failed SQL assertion with a nonzero exit code

**Interfaces:**
- The existing bootstrap verifier remains the entry point.
- The SQL file runs against the disposable Supabase-compatible PostgreSQL 17 bootstrap database using the existing roles `anon`, `authenticated`, and `service_role`.

- [ ] **Step 1: Add failing SQL assertions for schema and default privileges**

Extend the existing `DO $checks$` block with assertions that:
- `anon` and `authenticated` do not have CREATE on schema `public`.
- No PUBLIC, `anon`, or `authenticated` default ACL grants allow future public tables/sequences to be accessed unexpectedly.
- No PUBLIC/API-role default EXECUTE grant exposes future functions.
- API roles do not have unintended access to internal ADAE sequences.
- All intended public tables still have RLS enabled; the private TUS checkpoint table remains intentionally inaccessible to client roles without a policy.
- SECURITY DEFINER functions retain an explicit safe `search_path`.

Use catalogue checks (`pg_namespace`, `pg_roles`, `pg_default_acl`, `aclexplode`, `pg_class`, `pg_policies`, and `pg_proc`) rather than scanner heuristics.

- [ ] **Step 2: Run the bootstrap verifier and confirm the new checks pass on the clean baseline**

Run: `scripts/verify_supabase_bootstrap.sh` with `ADAE_BOOTSTRAP_DATABASE_URL` set to a fresh disposable PostgreSQL 17 database.

Expected: current intended grants pass; any unexpected schema/default privilege causes a specific SQL exception and nonzero exit.

- [ ] **Step 3: Add a CI database URL precondition**

Before database integration tests, add a shell step that fails when `ADA_TEST_DATABASE_URL` is empty and prints only the database host/database name (never credentials). Keep the developer-friendly skip behavior in test fixtures unchanged.

- [ ] **Step 4: Run focused DB, migration mirror, and security tests**

Run: `python -m pytest tests/test_supabase_migration_mirror.py tests/test_postgres_adapter.py tests/test_postgres_authorization_ledger.py tests/test_postgres_concurrency.py tests/test_supabase_config.py -q`

Then rerun the bootstrap verifier against the disposable PG17 database.

- [ ] **Step 5: Commit the database verification changes**

```bash
git add tests/supabase_bootstrap_security_checks.sql .github/workflows/ci.yml
git commit -m "test: enforce database schema and default privileges"
```

### Task 4: Disposition all database index-advisor findings

**Files:**
- Create: `docs/security/index-review.md`
- Optional create: `scripts/audit_index_coverage.sql` if a single read-only catalogue query makes the FK/index evidence reproducible

**Interfaces:**
- This task produces a review ledger only. It does not change database schema or migration history.

- [ ] **Step 1: Capture each of the 15 foreign-key index recommendations**

For each advisor finding, record table, FK columns, existing indexes with matching leading-column coverage, and the expected query path if known.

- [ ] **Step 2: Validate index coverage using PostgreSQL catalogues**

Use read-only queries against the disposable PG17 database and current Supabase catalog data already retrieved for this audit. If a candidate depends on a customer workload that is not available, mark that limitation rather than inventing a usage pattern.

- [ ] **Step 3: Record a disposition for every recommendation**

Use one of: `already_covered`, `candidate_needs_workload`, `add_index_supported_by_plan`, or `not_applicable`. Create exactly 15 ledger rows, one per advisor finding, each with the recommendation identifier, disposition, existing-index coverage, and supporting evidence. Any proposed index must include the exact query, before/after `EXPLAIN (ANALYZE, BUFFERS)` evidence, and write/storage trade-off. Do not add an index where representative data is unavailable.

- [ ] **Step 4: Record all 37 unused-index observations as workload-dependent**

Do not drop these indexes in PR A. Identify the missing production workload data and leave any proposed cleanup for a separately reviewed change.

- [ ] **Step 5: Validate the review ledger and commit**

Run: `python -c "from pathlib import Path; p=Path('docs/security/index-review.md'); s=p.read_text(); assert s.count('candidate_needs_work') + s.count('already_covered') + s.count('add_index_supported_by_plan') + s.count('not_applicable') >= 15"`

Commit: `git add docs/security/index-review.md && git commit -m "docs: disposition database index advisor findings"`. If a read-only catalogue query is useful, add it to the same commit.

### Task 5: Add repeatable dependency audit and an audit findings ledger

**Files:**
- Modify: `.github/workflows/ci.yml`
- Create: `docs/security/audit-findings.md`
- Create: `docs/security/audit-summary.json`

**Interfaces:**
- Use pinned `pip-audit==2.10.1` against the installed CI environment.
- Store the scan report and Python CycloneDX JSON SBOM under `build/security/` as CI artifacts; keep persistent source documentation under `docs/security/`.

- [ ] **Step 1: Add CI directory creation and pinned scanner installation**

Add a CI step that installs `pip-audit==2.10.1` after project dependencies are installed and creates `build/security/`.

- [ ] **Step 2: Add Python dependency scan and SBOM generation**

Run `pip-audit --format json --output build/security/pip-audit.json` and `pip-audit --format cyclonedx-json --output build/security/python-sbom.cdx.json`. A nonzero scanner result must fail CI. Do not silently continue or treat an unavailable vulnerability service as “no findings.”

- [ ] **Step 3: Add Worker dependency audit and SBOM generation**

After `npm ci`, run `npm audit --audit-level=high` and `npm sbom --sbom-format cyclonedx > ../../build/security/worker-sbom.cdx.json`. Keep the lockfile as the authoritative resolved tree.

- [ ] **Step 4: Write the human-readable audit findings ledger**

Create `docs/security/audit-findings.md` classifying the confirmed dependency-range issue and Wrangler/Node CI defect, the validated RLS scanner false positives, the duplicate applied migration history, the FK index recommendations, and any remaining unverified areas. Every finding contains severity, affected component, evidence, exploit preconditions, impact, remediation, test coverage, and residual risk.

- [ ] **Step 5: Write and validate machine-readable audit summary**

Create `docs/security/audit-summary.json` with schema version, repository/branch/commit, audit timestamp, findings array, severity counts, verification status, and explicit limitations. Each finding includes a stable ID, severity, status, affected component, evidence reference, remediation, and residual risk.

Run: `python -m json.tool docs/security/audit-summary.json >/dev/null`

- [ ] **Step 6: Upload CI evidence as workflow artifacts**

Add `actions/upload-artifact@v7` for `build/security/` with `retention-days: 14` and `if-no-files-found: error`. Keep reports free of credentials, environment dumps, customer data, and secret-bearing connection strings.

- [ ] **Step 7: Commit the supply-chain checks and report**

```bash
git add .github/workflows/ci.yml docs/security/audit-findings.md docs/security/audit-summary.json
git commit -m "ci: add dependency audit and security evidence"
```

### Task 6: Run the full PR A verification matrix

**Files:**
- Modify: `.github/workflows/ci.yml` if verification reveals a real CI wiring issue
- Modify: `docs/security/audit-findings.md` and `docs/security/audit-summary.json` to record final evidence

**Interfaces:**
- Use the existing CI job and its PostgreSQL 17 service. No alternate unit-test suite or production database is introduced.

- [ ] **Step 1: Run all Python tests with PostgreSQL 17 available**

Run: `python -m pytest -q -rs`

Expected: all applicable tests pass; any skip is listed and explained. The full CI environment must provide a live PostgreSQL 17 URL.

- [ ] **Step 2: Run lint and compile checks**

Run: `ruff check src tests`
Run: `python -m compileall -q src tests`

Expected: both commands exit zero.

- [ ] **Step 3: Run every conformance profile**

Run the four existing `adae-conformance` commands for `spiffe-jwt-svid`, `delegation-chain`, `cross-layer-binding`, and `revocation-freshness`, retaining JSON/JUnit outputs under `build/`.

Expected: all profiles pass and produce inspectable output.

- [ ] **Step 4: Run recovery, bootstrap, and mirror checks**

Run: `python scripts/run_postgres_pitr_drill.py --json-out build/recovery/postgres-pitr-drill.json`
Run: `scripts/verify_supabase_bootstrap.sh` against a fresh PG17 database.
Run: `python -m pytest tests/test_supabase_migration_mirror.py -q`

Expected: disposable recovery and bootstrap checks pass; source and hosted migration mirror tests remain unchanged.

- [ ] **Step 5: Run the Worker clean-install test matrix**

Run: `npm ci --no-fund`, `npm audit --audit-level=high`, `npm test`, `npx wrangler deploy --dry-run`, and `npm sbom --sbom-format cyclonedx` from `cloudflare/adae-trust-coordinator`.

Expected: no Node/Wrangler version mismatch; tests, audit, and dry-run pass.

- [ ] **Step 6: Run MCP conformance and inspect all generated security artifacts**

Run the existing server-initialize and tools-list MCP conformance scenarios. Validate both SBOMs and scan JSON outputs parse; inspect them for secrets and unexpected package findings.

- [ ] **Step 7: Run CodeRabbit review if the connected CLI authentication is available**

Use the authenticated review path on the final PR A diff. If authentication is unavailable, record that independent automated review was not run; do not claim a CodeRabbit pass.

- [ ] **Step 8: Update the audit ledger with exact commit and test results**

Record command, environment, commit SHA, result, and known skips. Do not report a pass for a test that was not run.

- [ ] **Step 9: Commit final verification evidence**

```bash
git add .github/workflows/ci.yml docs/security
git commit -m "docs: record ADAE hardening verification evidence"
```

### Task 7: Publish a draft hardening PR stacked on PR #9

**Files:**
- No source changes in this task; Git branch and PR metadata only.

**Interfaces:**
- Branch: `milestone/audit-hardening-v1`
- Base: `milestone/distributed-trust-runtime-v1`
- Draft PR title: `ADAE hardening: patch crypto dependency and repair CI`

- [ ] **Step 1: Confirm the branch is based on the exact PR #9 head**

Verify the merge base and parent commit against `5c007e8d6b53845b40b2bfc8e7ba807484f4fa1cc39ad7ce082d2a0a819c5e0e`.

- [ ] **Step 2: Confirm clean working tree and final CI status**

Run: `git status --short --branch` and inspect the GitHub Actions run for the exact head commit.

Expected: no uncommitted files and all required checks green; any blocked/unavailable external check is explicitly reported.

- [ ] **Step 3: Open a draft PR targeting PR #9's head branch**

Include in the PR body the confirmed root causes, test matrix/results, audit report links, residual risks, and explicit statements that production Supabase/Cloudflare were not changed and the PR is not merged.

- [ ] **Step 4: Verify PR stack integrity**

Confirm PR #8 and #9 remain open and unmodified, PR A targets PR #9's head branch, and PR A is draft.

---

## Completion gate

PR A is complete only when every acceptance criterion in the design's “PR A — hardening and audit closure” section is evidenced by actual test/CI outputs. A green lint-only run is insufficient. Production migrations, deploys, merges, and index changes not backed by workload evidence are outside this plan.
