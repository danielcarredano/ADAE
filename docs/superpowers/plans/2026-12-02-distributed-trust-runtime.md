# ADAE Distributed Trust Runtime Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Implement a durable per-tenant Cloudflare revocation consumer/replay coordinator and connect it to ADAE's existing Supabase-ledger outbox and execution boundary.

**Architecture:** Cloudflare SQLite Durable Objects maintain a strict per-tenant replica of the PostgreSQL revocation event head, sign existing consumer acknowledgements and short-lived status proofs, and atomically claim execution JTIs. The Python SDK authenticates service-to-edge requests, implements ADAE's existing RevocationConsumer contract, verifies status/claim JWS, and optionally gates ExecutionGateway; PostgreSQL remains canonical.

**Tech Stack:** Cloudflare Workers, SQLite-backed Durable Objects, Web Crypto Ed25519/HMAC, Vitest Workers integration, Python 3.11, cryptography, urllib/asyncio, existing PostgreSQL outbox and execution ledger.

**Spec:** docs/superpowers/specs/2026-12-02-distributed-trust-runtime-design.md

## Global Constraints
- PostgreSQL revocation epochs/events, delivery acknowledgements and ada_consume_action_bundle_v3 remain canonical.
- Never place Supabase service-role credentials or signing keys in Worker source, Wrangler plaintext variables, fixtures, or logs.
- Tenant state is isolated by deterministic tenant-ID Durable Object routing.
- All externally observable errors are normalized; no untrusted raw errors or secrets are returned.
- Protected execution fails closed when an explicitly configured coordinator cannot be reached or its signed proof cannot be verified.
- Existing behavior is backward compatible when the optional replay gate is not configured.
- Do not apply database migrations or write test rows to production Supabase; no new Supabase tables are required.

## Review Focus
- Duplicate delivery of the same epoch with altered payload, predecessor or signed source event must fail rather than silently acknowledge.
- An epoch gap or rollback must fail closed and must not advance the local head.
- Concurrent claims for the same JTI must have exactly one winning attempt; a same-attempt retry may reconcile but cannot change the signed payload.
- Expired/future/mismatched status proofs and signatures from unregistered keys must be rejected.
- Coordinator outage after the PostgreSQL execution claim must not permit the external adapter to run; the outcome must be recorded as failed before the effect begins.

---

### Task 1: Cloudflare per-tenant durable revocation coordinator

**Files:**
- Create: cloudflare/adae-trust-coordinator/src/worker.mjs
- Create: cloudflare/adae-trust-coordinator/wrangler.jsonc
- Create: cloudflare/adae-trust-coordinator/package.json
- Create: cloudflare/adae-trust-coordinator/vitest.config.mjs
- Create: cloudflare/adae-trust-coordinator/test/worker.test.mjs

**Interfaces:**
- Produces a TENANT_TRUST SQLite-backed namespace, TenantTrustCoordinator, and HTTP endpoints POST /internal/v1/tenants/:tenant/revocations, GET /internal/v1/tenants/:tenant/status, and POST /internal/v1/tenants/:tenant/replay-claims.
- Produces signed acknowledgement profile adae-revocation-ack/1, status profile adae-revocation-status/1, and replay profile adae-replay-claim/1.

- [x] Write Vitest Durable Object tests for exact sequential epoch, identical retry, fork/gap/rollback rejection, tenant isolation, durable SQLite state, signed acknowledgements, status expiry and concurrent replay claims.
- [x] Run those tests and confirm expected RED failures before implementation.
- [x] Implement the Worker, HMAC service authentication, deterministic tenant routing, SQLite durable state and Ed25519 JWS signing.
- [x] Run Cloudflare Vitest suite; add Wrangler dry-run validation.

### Task 2: Python integration SDK and execution gate

**Files:**
- Create: src/ada_ledger/cloudflare_trust.py
- Modify: src/ada_ledger/execution.py
- Modify: src/ada_ledger/host_runtime.py
- Modify: src/ada_ledger/__init__.py
- Create: tests/test_cloudflare_trust.py
- Modify: tests/test_execution.py

**Interfaces:**
- CloudflareTrustCoordinator.deliver_revocation(event: RevocationEvent) -> str implements the existing consumer contract.
- CloudflareTrustCoordinator.get_verified_status(*, tenant_id, expected_epoch, expected_event_digest) -> VerifiedCoordinatorStatus verifies status JWS against the registered public JWK and expected canonical head.
- CloudflareTrustCoordinator.claim_execution(*, tenant_id, action_jti, action_digest, attempt_id, principal_subject, oauth_client_id, executor_id) -> VerifiedReplayClaim claims one-time action execution in the tenant DO.
- ExecutionGateway(..., replay_guard=None) remains backward-compatible. When supplied, it claims after receipt validation and before any external adapter call.

- [x] Write Python tests for HMAC parity, event serialization, non-200 handling, bad ack/status/claim signature, stale status, wrong tenant, expiry, and request body/path tampering.
- [x] Write a gateway regression test proving coordinator outage/conflict prevents the adapter call and records a terminal failure.
- [x] Run tests and confirm expected RED failures.
- [x] Implement the async Python client using standard-library HTTP transport by default and injectable transport for tests.
- [x] Integrate the optional replay gate with a fail-closed outcome and explicit host-injected coordinator.
- [x] Run focused Python tests and affected execution/revocation suites.

### Task 3: Operations, key lifecycle, registration and release evidence

**Files:**
- Create: scripts/generate_cloudflare_trust_key.py
- Create: scripts/register_cloudflare_revocation_consumer.py
- Create: docs/hardening/2026-12-02-distributed-trust-runtime-v1.md
- Modify: README.md
- Add shared HMAC/JWS vectors in conformance/ and test them from Python and JS.

**Interfaces:**
- Key generation writes a 32-byte Ed25519 seed to a mode-0600 output file and a public-only Ed25519 JWK separately; console output must not reveal the private seed.
- Registration is explicit and calls PostgresLedger.register_revocation_consumer() only for an administrator-authorized tenant and provided public key; it must not auto-register arbitrary tenants at runtime.
- Runbook describes secret injection, deployment, status verification, rebuild from Postgres outbox, key rotation overlap and key revocation.

- [x] Add cross-language HMAC/JWS conformance vectors; write failing tests for tamper and mismatched profile.
- [x] Implement operator scripts and runbook with no live tenant mutation.
- [x] Run the full Python suite, Worker runtime suite, lint/type checks, and Wrangler dry run.
- [x] Record exact results and known gaps in machine-readable evidence.
- [x] Commit on a new branch based on PR #8 and open a draft PR; do not merge.


## Publication boundary

The implementation and local validation tasks are complete. The only remaining release step is the draft stacked PR; no production Cloudflare deployment or Supabase mutation is part of this milestone.
