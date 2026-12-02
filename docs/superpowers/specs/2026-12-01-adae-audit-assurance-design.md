# ADAE Audit and Assurance Roadmap — Design

**Date:** 2026-12-01  
**Repository:** shshhsdans-alt/New-project-  
**Starting point:** milestone/distributed-trust-runtime-v1 (PR #9 head)  
**Status:** Proposed; product implementation has not started

## Intent

ADAE is intended to become an open, dual-layer (network + application) multi-hop delegation, attestation, provenance, and cascading-revocation layer. Its intended adopters include agent-platform builders, infrastructure and wallet security teams, institutional integrators, and independent security engineers.

The next milestone should prove and improve the system before adding more feature surface: close confirmed dependency and CI defects, complete the security audit, then give customers a repeatable way to challenge protocol guarantees and inspect reproducible evidence.

This design does not promise that no bug can ever exist. It requires explicit trust boundaries, fail-closed behavior, independently reproducible tests, measured operational characteristics, and transparent known limitations.

## Verified starting findings

These findings come from the preceding read-only repository, CI, and live-database audit:

1. The Python manifest permits cryptography versions >=45,<47. This admits versions affected by known advisories. PyCA's current version during the audit is 50.0.2. ADAE uses X.509/SPIFFE certificate-verification paths, so this is a security-critical dependency.
2. The GitHub Actions workflow selects Node 20, but pinned Wrangler 4.170.0 requires Node >=22.12.0. The current PR #9 CI failure is a toolchain mismatch; it does not establish a protocol test failure.
3. Live PostgreSQL inspection found RLS enabled on all 33 public tables. The private TUS checkpoint table intentionally has no client policy. Checked anon/authenticated roles had no direct table-write grants. The scanner's initial “missing RLS” findings conflict with the live catalog and must not be fixed by blindly adding user_id policies to system tables.
4. Supabase surfaced 15 foreign-key indexing recommendations and 37 unused-index observations. These require query-plan/workload review; they are not automatic instructions to add or drop indexes.
5. Two hosted migration revisions have byte-identical SQL and are explicitly mapped to the same source migration. The SQL is idempotent function/permission definition. Preserve hosted history; do not rewrite applied revisions.
6. The previous test baseline recorded 387 Python tests passing with four DB-dependent skips when no DB URL was configured, 15 Cloudflare Worker runtime tests, and 24 focused Python SDK/execution tests. A complete PostgreSQL 17 run and post-fix Wrangler dry-run are still required.

## Goals

- Remove the confirmed vulnerable cryptography version range and validate compatibility across Python 3.11, X.509, SPIFFE, signing, parsing, and all project tests.
- Make the Worker CI toolchain compatible with pinned Wrangler and reproducible from a committed npm lockfile.
- Finish source-to-runtime review of identity verification, delegation attenuation, revocation ordering/propagation, provenance, persistence, outbox delivery, Worker projection, database privileges, and failure behavior.
- Add isolated, independently implemented conformance and adversarial tests for core security invariants.
- Produce a synthetic-data customer assurance bundle containing commit identity, dependency inventory, test outcomes, benchmark context, hashes, and known limitations.
- Preserve PR #8 and #9 and keep production Supabase and Cloudflare untouched.

## Non-goals and anti-goals

- No claim of “100% secure,” “bug-free,” or “impossible to hack.”
- No claim of certification, compliance, or independent penetration testing unless actually completed.
- No production Supabase migration, DDL, schema/data write, branch merge, or destructive action.
- No production Cloudflare deployment, namespace/hostname change, secret change, or traffic routing change.
- No merge of existing or new PRs.
- No speculative index additions or deletion of indexes based only on advisor output.
- No blanket RLS policies based on static scanner suggestions.
- No fabricated benchmark figures or benchmark claims without environment/workload details.
- No production/customer data in demos or test fixtures.
- No changes to already-applied migration files or hosted migration history.

## Approaches considered

**A. One combined PR.** Fix dependencies and CI, finish the audit, and add assurance tests in one large PR. This has fewer review objects, but combines infrastructure, runtime, and test-harness changes into a larger and less attributable review.

**B. Two stacked PRs — recommended.** PR A hardens dependencies/CI, closes the audit, reviews database privileges/indexes, and publishes the risk ledger. PR B adds conformance vectors, independent verification, adversarial/failure tests, benchmarks, and customer evidence. PR B is based on PR A. This creates two review cycles but keeps the security fixes and assurance harness independently inspectable.

**C. Assurance first.** Build the customer test suite before fixing known dependency and CI issues. This might expose gaps sooner, but produces evidence against a known-weak dependency range and broken CI gate. Not recommended.

## Security invariants that become release tests

1. **Tenant isolation:** tenant A principals, delegations, keys, receipts, revocations, and evidence cannot be read or used by tenant B.
2. **Attestation validity:** forged signatures, unknown issuers/key IDs, wrong algorithm bindings, malformed claims, expired claims, and disallowed future timestamps fail closed.
3. **Delegation attenuation:** each hop preserves or narrows authority, audience, lifetime, scope, and constraints; it cannot widen parent authority.
4. **Cascading revocation:** revoking an ancestor prevents descendant use within the documented consistency/freshness bound, including delayed delivery and consumer restart.
5. **Action-versus-revocation linearization:** a protected action racing revocation has one database-serialized result; both cannot be treated as committed.
6. **Replay/idempotency:** duplicate, reordered, stale, forked, and concurrent deliveries cannot create duplicate authority or bypass revocation.
7. **Key lifecycle:** rotation, overlap, retirement, unknown-key handling, and cache refresh cannot make an untrusted key acceptable or retain a retired key beyond the documented bound.
8. **Provenance integrity:** hashes, signatures, Merkle proofs, timestamps, and chain links detect unauthorized mutation, omission, substitution, and reordering.
9. **Durable recovery:** crashes between DB commit, outbox publication, Worker projection, acknowledgement, and checkpoint update do not lose a committed revocation or grant authority from an uncommitted event.
10. **Least privilege/fail closed:** missing DB context, unavailable key material, expired leases, stale revocation state, provider failure, and partial initialization never silently grant authority.

Where the existing protocol does not specify a freshness or propagation bound, the audit must record an unresolved product contract. The implementation must not invent a customer SLA.

## PR A — hardening and audit closure

- Change the candidate dependency constraint to cryptography >=50.0.2,<51, then prove compatibility with the full Python 3.11 suite and all certificate/SPIFFE paths. Record the resolved version and advisory scan.
- Pin CI to the tested Node 22 line (the audit workspace has Node 22.23.5), use one shared version source, commit the Worker lockfile, and use npm ci. Do not add permissive peer-dependency flags without documenting the exact conflict.
- Add pinned, maintained dependency/artifact checks and machine-readable results; avoid unpinned “latest” tool downloads in trusted CI.
- Finish schema CREATE/USAGE and default-ACL checks, table/sequence grants, table owners, RLS enabled/forced status, policy expressions, function EXECUTE grants, and security-definer search paths. Add regression tests in a disposable DB.
- Review all 15 FK index candidates against leading columns of existing indexes, real query patterns, and EXPLAIN (ANALYZE, BUFFERS). Add only indexes justified by measured read-path value and acceptable write/storage cost.
- Treat the 37 unused-index notices as workload-dependent; do not drop indexes without representative workload and explicit review.
- Review trust boundaries for unsafe logging, secret leakage, provider failure, stale cache, partial startup, and fail-open behavior.
- Produce a structured audit ledger. Every finding records severity, component, evidence, exploit preconditions, impact, remediation, test coverage, and residual risk. Mark scanner false positives and unverified points explicitly.

**PR A acceptance**

- Dependency range excludes the identified affected versions and resolves to the approved tested release.
- Full Python suite passes on Python 3.11 with PostgreSQL 17. Every skip is explained rather than counted silently as a pass.
- Ruff, compile checks, migration mirror, schema privilege/RLS checks, Worker tests, Wrangler dry-run, and MCP conformance pass.
- CI uses a Wrangler-supported Node runtime and reproducible npm installation.
- No known Critical/High issue introduced or exposed by PR A remains untriaged; accepted residual risk is documented.
- FK index recommendations are dispositioned with evidence; no index is changed just to silence an advisor.
- PR A is draft, targets the PR #9 head, and is not merged or deployed.

## PR B — independent assurance and customer evidence

- Publish versioned, deterministic valid and invalid vectors for canonicalization, signatures, delegation attenuation, freshness, revocation, and provenance.
- Implement a separate TypeScript/Node verifier for the shared vectors. It must not call the Python implementation or share its core validation functions; document limits to its independence.
- Build an adversarial runner using synthetic tenants, keys, agents, receipts, and revocation chains. Require an explicitly disposable database and refuse production-looking targets.
- Add negative tests and controlled fault injection for forged/expired/future attestations; wrong issuer/key/algorithm; delegation-scope widening; missing/reordered/forked revocations; replay races; action-versus-revocation races; duplicate outbox delivery and expired leases; Worker termination/restart; key rotation and cache staleness; backup restore; and evidence mutation.
- Exercise multi-hop chains at increasing depth and fan-out, including a revoked intermediate hop with descendants. Measure propagation against the documented bound.
- Add deterministic benchmarks reporting p50, p95, p99, throughput, error rate, and revocation propagation delay. Record CPU, memory, DB version/size, runtime versions, concurrency, warm-up, sample count, workload, and commit hash.
- Generate Markdown/HTML and JSON evidence. Hash every artifact and include commit, dependency/SBOM digest, test names/results, config, benchmark environment, and limitations. Use only test-run or customer-controlled signing keys, never production keys.
- Publish a red-team operator guide covering safe setup, test scope, expected behavior, failure interpretation, cleanup, and an explicit prohibition on unauthorized production/third-party testing.

**PR B acceptance**

- Every invariant above has positive and negative/adversarial tests; critical race/recovery invariants include concurrency/fault injection.
- Python and the independent verifier agree on all published vectors.
- The suite catches intentional mutations such as accepting an expired token, skipping ancestor revocation, allowing cross-tenant reads, or accepting modified evidence.
- Reports reproduce from a clean checkout and include exact commit, dependencies, configuration, test outcomes, and benchmark context.
- Benchmarks are actual measurements; regression thresholds are set only after a stable baseline is collected.
- Reports say this is engineering test evidence, not certification or a guarantee that no defect exists.
- PR B remains a draft stacked on PR A and is not merged or deployed.

## Customer demonstration matrix

| Scenario | Observable result | Evidence |
|---|---|---|
| Tenant isolation | Tenant B cannot enumerate or use Tenant A data | Negative tests and DB privilege/policy report |
| Multi-hop delegation | Scope/lifetime narrow at every hop; widening is rejected | Signed vectors and chain trace |
| Cascading revocation | Parent revocation invalidates descendants inside the declared bound despite retries/restarts | Revocation trace and propagation timings |
| Replay/race defense | Replays are idempotently rejected; action/revocation has one serialized result | Concurrent test transcript and DB evidence |
| Key rotation | Retired/unknown keys behave per the lifecycle contract | Rotation vectors and decision matrix |
| Crash/recovery | Crashes at commit/delivery boundaries do not lose committed revocation | Failure-injection and recovery report |
| Provenance tampering | Modified/missing/reordered evidence fails verification | Hash diffs and independent verifier result |
| Performance | Measured latency/throughput under a disclosed load | Raw benchmark JSON and generated report |

This package helps a customer's security engineer evaluate ADAE; it does not replace a scoped independent penetration test or protocol review.

## Branching, safeguards, and risks

- Preserve PR #8 and PR #9 exactly; do not rebase, force-push, close, merge, or rewrite them.
- PR A branches from PR #9 head and targets PR #9. PR B branches from PR A and targets PR A.
- Both remain draft until acceptance criteria and independent review pass.
- No production deploy or migration during either PR.
- Compatibility risk: cryptography 50.x can change behavior; require certificate/SPIFFE/signature regression results.
- Database fidelity risk: local PostgreSQL does not reproduce every Supabase role, extension, or hosted setting; distinguish portable checks from Supabase-specific checks.
- Independence risk: shared verifier logic can mask shared bugs; use separately written vector-driven code.
- Performance risk: report raw measurements and environment; do not claim a universal SLA from one sandbox.
- Scanner disagreements must be reconciled against source and live catalog, preserving raw output and explaining false positives.

Exact test module names, report renderer, scanner choice, and file organization are builder decisions provided they satisfy the goals and acceptance criteria. This is a design document only: no product code, dependency, migration, or production setting has been changed.
