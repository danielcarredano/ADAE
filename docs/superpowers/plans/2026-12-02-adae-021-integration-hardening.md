# ADAE 0.21 Distributed Trust and Security Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Integrate the 0.18 hardened request, revocation, identity, provenance, and liability controls into the existing 0.20 distributed runtime without removing any 0.20 capability.

**Architecture:** 0.20 is the base branch and compatibility contract. Port new security primitives and additive SQL migrations, then adapt existing Postgres/MCP/host interfaces to use one v4 acceptance path while retaining Cloudflare trust coordination, SPIRE JWT/X.509, provider adapters, RDS IAM, revocation outbox, and recovery.

**Tech Stack:** Python 3.11+, PostgreSQL 17/Supabase layout, psycopg 3, cryptography 51.x, PyJWT 2.15.x, MCP SDK 2.x, Cloudflare Workers/Wrangler pinned by the 0.20 lockfile, Ed25519/JWS, COSE/CBOR, pytest, Hypothesis, CycloneDX/pip-audit.

**Spec:** docs/superpowers/specs/2026-12-02-adae-021-integration-hardening-design.md

## Global Constraints

- Base only on milestone/audit-hardening-v1 (0.20.0); target candidate version 0.21.0.
- Keep the proprietary license; do not import PR #11's Apache-2.0 license change.
- Preserve existing Cloudflare, SPIRE JWT/X.509, SNI rotation, RDS IAM, provider interop, revocation outbox, Supabase storage/TUS, and PITR capabilities.
- All SQL migrations are additive, ordered after 20261201233434, mirrored exactly under supabase/migrations, and tested against PostgreSQL 17.
- No production DDL, data writes, secret operations, Cloudflare deployments, or customer traffic.
- No request may accept an action through legacy v2/v3 when v4 is available; server-derived bounds and database state are authoritative.
- Use TDD for each behavior: add test, observe failure, implement minimal change, pass targeted tests, then full related suite.
- Pin cryptography to >=51.0.0,<52 and PyJWT to >=2.15.1,<3; pin CI bootstrap pip==26.3 and setuptools==84.2.1.
- Avoid unsupported certification/production-readiness claims; report test coverage and external review gaps explicitly.

## Review Focus

- Existing 0.20 mTLS + JWT-SVID + OAuth binding must survive the new DPoP/delegatee proof path.
- A stale or partially acknowledged revocation epoch must never pass after reconnect or on a concurrent HTTP/2 stream.
- Duplicate, reordered, lost, or retried revocation events must preserve exactly-once state transitions and current-epoch acknowledgement.
- A legacy service-role credential must not bypass the v4 acceptance contract or scoped revocation authorization.
- An old witness checkpoint, split view, forked root, or single compromised witness must not be accepted as independent transparency assurance.

---

### Task 1: Port pure protocol primitives and independent evidence

**Files:**
- Create: src/ada_ledger/request_path.py
- Create: src/ada_ledger/revocation_authority.py
- Create: src/ada_ledger/revocation_subjects.py
- Create: src/ada_ledger/connection_guard.py
- Create: src/ada_ledger/signing.py
- Create: src/ada_ledger/receipts.py
- Create: src/ada_ledger/tlog.py
- Create: src/ada_ledger/witness.py
- Create: src/ada_ledger/liability.py
- Create: src/ada_ledger/provenance_verify.py
- Modify: src/ada_ledger/__init__.py (merge exports; retain every 0.20 export)
- Test: tests/test_request_path.py
- Test: tests/test_revocation_authority.py
- Test: tests/test_connection_guard.py
- Test: tests/test_liability.py
- Test: tests/test_provenance.py (signed receipts, transparency log, witness quorum/state and evidence tamper cases)
- Test: tests/test_verify_evidence_cli.py

**Interfaces:**
- Consumes: existing 0.20 delegation, canonical JSON, signer, X.509 SVID, transparency, and revocation interfaces.
- Produces: request/chain verifier, scoped revocation token API, per-request connection guard, Ed25519/JWS signer/receipt API, signed log/witness API, COSE liability API, provenance verification CLI/API.

- [ ] Step 1: Add unit tests for malformed chain shape, duplicate hop, invalid canonical digest, hop/capability widening, stale/expired request, unsupported algorithm, malformed CBOR, duplicate CBOR map keys, JWS type/key mismatch, invalid inclusion proof, witness rollback/fork, and changed liability terms.
- [ ] Step 2: Run the targeted tests and confirm the new module imports/behaviors fail as expected before implementation.
- [ ] Step 3: Port the pure 0.18 primitives module-by-module, adapting imports to existing 0.20 canonical_json, delegation, trust, and transparency APIs; do not overwrite existing modules with different contracts.
- [ ] Step 4: Merge package exports and add compatibility tests asserting all prior 0.20 names still import.
- [ ] Step 5: Run targeted pure-Python tests, ruff, and compileall.

Run: pytest -q tests/test_request_path.py tests/test_revocation_authority.py tests/test_connection_guard.py tests/test_liability.py tests/test_provenance.py tests/test_verify_evidence_cli.py
Expected: all targeted tests pass; no existing 0.20 export removed.

### Task 2: Additive PostgreSQL migrations and sole v4 acceptance path

**Files:**
- Create: migrations/20261202000100_h1_qualify_digest_pin_search_paths.sql
- Create: migrations/20261202000200_single_request_path_bindings.sql
- Create: migrations/20261202000300_scoped_identity_revocation.sql
- Create: migrations/20261202000400_dual_layer_binding.sql
- Create: migrations/20261202000500_signed_receipts_transparency.sql
- Create: migrations/20261202000600_cross_org_liability.sql
- Create: migrations/20261202000900_accept_action_v4.sql
- Create: migrations/20261202000950_revoke_legacy_v3_acceptance.sql
- Create: matching byte-identical files under supabase/migrations/
- Modify: tests/test_supabase_migration_mirror.py
- Modify: tests/supabase_bootstrap_security_checks.sql
- Test: tests/test_h1_supabase_layout.py
- Test: tests/test_binding_postgres.py
- Test: tests/test_request_path_postgres.py

**Interfaces:**
- Consumes: 0.20 ledger schema, 0.20 outbox/acknowledgement history, execution receipt tables and the pure primitives from Task 1.
- Produces: SQL function public.ada_accept_action_v4(jsonb), receipt-binding tables, scoped revocation authorization, trust-domain/principal-binding tables, signed-receipt/log tables, liability terms/statements, and grants/RLS/immutable triggers.

- [ ] Step 1: Write fresh-database SQL tests proving the current 0.20 execution RPC works with pgcrypto only in extensions, not on a widened search_path; add tests for server-derived delegation ceilings and terminal expiry; assert all new tables use tenant RLS and no untrusted role has DML or EXECUTE bypass.
- [ ] Step 2: Run the new SQL tests against an empty disposable PostgreSQL 17 database and verify expected failures before migrations are added.
- [ ] Step 3: Add the H1 hashing/search_path migration using pg_catalog.sha256 and schema-qualified object references; preserve owner and least-privilege grants.
- [ ] Step 4: Add H2/H3/H4/H5/H6 migrations in order; reconcile existing 0.20 revocation/outbox, trust-anchor and transparency tables rather than duplicating equivalent concepts.
- [ ] Step 5: Add exact Supabase migration mirrors and byte-equality tests; never edit existing applied migration files.
- [ ] Step 6: Run the complete migration/bootstrap and SQL security checks on a fresh PostgreSQL 17 Supabase-layout database.

Run: scripts/verify_supabase_bootstrap.sh
Expected: clean migration/bootstrap; all tables/policies/functions and ACL checks pass; migration mirror set is exact; no public, anon, or authenticated privilege escalation.

### Task 3: Integrate PostgresLedger and enterprise authorization

**Files:**
- Modify: src/ada_ledger/postgres.py
- Modify: src/ada_ledger/enterprise_authorization.py
- Modify: src/ada_ledger/execution_gateway.py
- Test: tests/test_enterprise_authorization.py
- Test: tests/test_postgres_concurrency.py
- Test: tests/test_execution_gateway.py
- Test: tests/test_request_path_postgres.py

**Interfaces:**
- Consumes: Task 1 request, revocation, receipt and liability primitives; Task 2 public.ada_accept_action_v4(jsonb).
- Produces: one PostgresLedger v4 acceptance method, durable signed receipt context, liability association per hop, and execution-time freshness checks.

- [ ] Step 1: Add tests showing PostgresLedger and PostgresMcpAuthorizationBackend reject widening, expired chain, cross-tenant roots, wrong terminal principal, duplicate nonce, wrong revocation epoch, missing executor acknowledgement, altered liability statement and legacy acceptance RPC use.
- [ ] Step 2: Run the tests against the old implementation and observe the intended failures.
- [ ] Step 3: Add a single typed request structure and call public.ada_accept_action_v4(jsonb) from the one PostgresLedger acceptance entrypoint; derive ceilings and authoritative time from verified policy/database state.
- [ ] Step 4: Bind receipt, evidence, liability and revocation records to the same tenant/action/hop inside the acceptance transaction; do not create a second independent acceptance transaction.
- [ ] Step 5: Ensure execution-time claim re-checks revocation chain integrity and all acknowledgement epochs; fail closed on stale/incomplete state.
- [ ] Step 6: Confirm the old v3 RPC has no production Python caller before revoking service_role EXECUTE; keep idempotent compatibility migration only if needed for upgrade sequencing.
- [ ] Step 7: Run all Postgres and execution-gateway tests on fresh DB.

Run: pytest -q tests/test_enterprise_authorization.py tests/test_postgres_concurrency.py tests/test_execution_gateway.py tests/test_request_path_postgres.py
Expected: all concurrency, replay, stale epoch, expiry, and execution-boundary tests pass; exactly one concurrent acceptance succeeds.

### Task 4: Integrate MCP and the 0.20 production host without feature loss

**Files:**
- Modify: src/ada_ledger/binding.py
- Modify: src/ada_ledger/mcp_server.py
- Modify: src/ada_ledger/host_runtime.py
- Modify: src/ada_ledger/host.py
- Modify: tests/test_host_runtime.py
- Modify: tests/test_host_app.py
- Modify: tests/test_live_cross_layer_binding.py
- Modify: tests/test_spiffe_workload_api.py
- Modify: tests/test_x509_svid.py
- Modify: tests/test_x509_tls_rotation.py
- Test: tests/test_connection_guard.py

**Interfaces:**
- Consumes: existing 0.20 ProductionHostConfig, SPIRE JWT/X.509 clients, SNI TLS router, OAuth verifier, CrossLayerBindingVerifier, plus Task 1 guard/proof APIs.
- Produces: composite live identity proof, per-request connection guard, token confirmation/delegatee proof, and request epoch/liability fields while preserving current host factory, startup/readiness, shutdown, and adapter contracts.

- [ ] Step 1: Add regression tests that fail if X.509 Workload API client, SNI rotation, mTLS peer verification, OAuth/SPIFFE cross-layer binding, edge auth, or host shutdown wiring disappears.
- [ ] Step 2: Add MCP tests for missing/mismatched DPoP confirmation, delegatee proof over wrong action/resource/chain, stale revocation epoch, malformed liability list, and trusted-state absence. User-supplied identity headers must not satisfy these checks.
- [ ] Step 3: Compose RevocationConnectionGuard around the existing 0.20 host app and preserve trusted TLS state/connection IDs from its X.509 middleware.
- [ ] Step 4: Merge MCP request models to carry revocation epoch, delegatee proof and liability statement(s) alongside the existing cross-layer identity and binding fields.
- [ ] Step 5: Keep the exact configured mTLS/JWT-SVID/OIDC cross-layer verifier path; the new DPoP/delegatee proof supplements it and does not replace it.
- [ ] Step 6: Run host, MCP, cross-layer, SPIRE JWT/X.509, SNI rotation and connection-guard tests.

Run: pytest -q tests/test_host_runtime.py tests/test_host_app.py tests/test_live_cross_layer_binding.py tests/test_spiffe_workload_api.py tests/test_x509_svid.py tests/test_x509_tls_rotation.py tests/test_connection_guard.py
Expected: all pre-existing 0.20 host and cross-layer behaviors remain covered and pass; every new proof/freshness negative case is denied.

### Task 5: Conformance, red-team, package and CI assurance

**Files:**
- Add the 0.18 protocol vector/red-team package under conformance/ without replacing src/adae_conformance/.
- Modify: pyproject.toml
- Modify: .github/workflows/ci.yml
- Modify: .github/workflows/conformance.yml
- Modify: .github/workflows (existing Worker, SPIRE and recovery workflows only where needed)
- Modify: docs/verification-record-2026-12-01.md or add a new 0.21 verification record
- Test: tests/test_worker_toolchain_policy.py
- Test: tests/test_dependency_security_policy.py
- Test: tests/test_ci_database_contract.py
- Test: tests/test_verify_evidence_cli.py

**Interfaces:**
- Consumes: the two existing 0.20 conformance profiles and Task 1/2 new 0.18 vectors/red-team suite.
- Produces: a 0.21 wheel/sdist containing the runtime, both conformance packages, all SQL migrations, schemas, and CLI entrypoints; hosted CI with full dependency audit, SBOM and test artifacts.

- [ ] Step 1: Add tests for all 0.20 public imports plus the newly exported APIs; add wheel-inspection tests for SQL migration mirrors, schema files, both profile corpora and CLI entrypoints.
- [ ] Step 2: Bump package to 0.21.0; preserve the existing test/host/spire/aws optional dependency groups; set cryptography >=51.0.0,<52 and PyJWT >=2.15.1,<3; pin pip==26.3 and setuptools==84.2.1 in CI.
- [ ] Step 3: Include both 0.20 and 0.18 conformance suites in the wheel and run both in GitHub Actions.
- [ ] Step 4: Audit the complete installed Python environment with pip-audit; emit JSON and CycloneDX SBOM; upload coverage, conformance, red-team, audit and SBOM artifacts.
- [ ] Step 5: Preserve Node/Wrangler version pins and Worker tests; keep both hosted workflows triggered on this milestone branch.
- [ ] Step 6: Run lint, compile, package wheel/sdist, npm ci/audit/test and Wrangler dry-run.

Run: ruff check src tests conformance && python -m compileall -q src tests conformance && pytest -q -rs
Expected: all Python/unit/PostgreSQL tests pass; both conformance suites and red-team gate pass; clean dependency audit and valid build artifacts.

### Task 6: Full milestone verification and evidence bundle

**Files:**
- Create: docs/verification-record-0.21-integration-hardening.md
- Create: docs/security/0.21-integration-audit-summary.json
- Update: README.md only after measured verification is complete.

**Interfaces:**
- Consumes: all previous tasks and disposable PostgreSQL/Cloudflare/SPIRE test environments.
- Produces: versioned audit record, hashes of CI artifacts, coverage results, conformance/red-team reports, recovery evidence, unresolved-risk ledger and draft PR.

- [ ] Step 1: Run all Python tests with disposable PostgreSQL 17 and the production-shaped Supabase schema.
- [ ] Step 2: Run both conformance suites, all red-team attacks, Hypothesis parser fuzzing, and TLS/SPIRE rotation tests.
- [ ] Step 3: Run Cloudflare Durable Object Worker install/audit/test and Wrangler dry-run; do not deploy.
- [ ] Step 4: Run encrypted PostgreSQL PITR/restore verification on disposable resources only.
- [ ] Step 5: Build wheel and sdist, inspect required members, run pip check and full pip-audit, and verify SBOM contents.
- [ ] Step 6: Create a verification record that distinguishes local/hosted proof from external validations still outstanding; add evidence artifact IDs and SHA-256 digests.
- [ ] Step 7: Open a draft PR against milestone/audit-hardening-v1; do not merge or deploy.

Run: full project verification commands plus the exact disposable DB, Worker, SPIRE and recovery commands documented in the verification record.
Expected: all required checks pass or any blocker is clearly recorded; no production resources were touched.

---

## Required integration rulings

- When file conflicts occur, the 0.20 implementation is the base. Port 0.18 behavior into it; never take the 0.18 host_runtime.py or mcp_server.py wholesale.
- Existing 0.20 transparency/checkpoint APIs remain supported. New independent log/witness APIs must coexist or be adapted behind a tested compatibility surface.
- Existing 0.20 migration history is immutable; new SQL is additive and mirrored.
- Existing 0.20 customer-host config stays stable. New configuration must be optional by default and fail closed when the customer enables the corresponding enforcement mode.
- Existing 0.20 unit, PostgreSQL, Worker, and SPIRE test suites remain mandatory gates.
