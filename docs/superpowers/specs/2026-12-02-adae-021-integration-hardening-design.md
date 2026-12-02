# ADAE 0.21 Distributed Trust and Security Integration Design

**Status:** implementation authorized by the user's request to continue the 0.20 integration-hardening milestone  
**Baseline:** 0.20.0 feature line, branch milestone/audit-hardening-v1  
**Target:** 0.21.0 integration candidate  
**Related implementation:** PR #12 (0.18.0 core hardening), PR #13 (CI dependency audit), PR #10 (0.20 dependency/CI hardening)

> **Superseding owner decision (0.22 follow-on):** The initial 0.21 plan below said not to force a license change unless the owner chose one. The owner subsequently directed that ADAE be an open, independently implementable protocol. This follow-on therefore adopts Apache-2.0 for the 0.21 integration candidate and publishes the full 0.21 protocol profile, security policy, schemas and reproducible conformance manifest. The original statement is historical and no longer governs this branch.

## Intent

ADAE 0.21 unifies the existing 0.20 distributed trust runtime with the strongest security controls developed independently in the 0.18 core-hardening line. The result must remain the 0.20 product: the distributed Cloudflare trust coordinator, durable revocation outbox, customer-host lifecycle, AWS RDS IAM, SPIRE JWT/X.509 Workload API integrations, X.509 SNI listener rotation, Supabase storage/checkpoint facilities, and verified PostgreSQL recovery are retained.

The 0.18 line is an input to this integration, not a replacement architecture. A straight branch merge is prohibited because it drops existing 0.20 cross-layer MCP and X.509 host behavior in the conflicting files.

## Goals

1. Make action authorization and acceptance use one canonical, bounded, server-validated request path. Server-side policy and database state determine ceilings; callers cannot widen them.
2. Enforce expiry, tenant binding, replay prevention, exact principal/delegatee binding, and current revocation state at authorization and at the execution boundary.
3. Strengthen revocation with scoped, cryptographically authorized requests and close/deny already-open keep-alive connections when the authenticated transport identity is revoked.
4. Preserve and strengthen cross-layer identity: OAuth/OIDC principal, mTLS peer X.509-SVID, SPIFFE JWT-SVID, token confirmation/DPoP where configured, and terminal delegatee proof-of-possession must agree. Caller-provided identity headers remain untrusted.
5. Produce signed, independently verifiable action receipts and tamper-evident transparency evidence. Support independent witnesses and verifiable inclusion/consistency proofs without treating a single witness as a trust root.
6. Bind each delegation hop to explicit cross-organization liability terms and signatures, with the exact hop digest and registered terms as the durable subject.
7. Keep 0.20 revocation delivery, Cloudflare coordination, host lifecycle, provider adapters, and database recovery behavior operational and tested.
8. Produce a reproducible assurance package: full unit/integration tests, versioned conformance vectors, red-team cases, dependency audit, SBOM, packaging validation, recovery drill, and operator evidence.

## Non-goals

- No replacement of the 0.20 Cloudflare coordinator, revocation outbox, OIDC/SPIFFE/X.509 host, or AWS/Supabase infrastructure.
- No unapproved license change. This condition was satisfied by the owner's subsequent explicit Apache-2.0 open-protocol decision documented above.
- No live production migration, production data mutation, Cloudflare deployment, secret rotation, customer traffic, or outbound customer calls.
- No claim of independent certification or complete security based only on local tests and CI.
- No acceptance bypass for legacy v2/v3 functions once the v4 request path is proven integrated; compatibility readers may remain where needed, but authorization must fail closed on the old acceptance path.

## Approaches considered

### A. Merge the 0.18 branch into 0.20 unchanged
Rejected. The local merge dry-run produced nine conflicts and the 0.18 implementation removes existing 0.20 runtime wiring in host_runtime.py and mcp_server.py, including the existing X.509/SPIRE and cross-layer verifier integration.

### B. Cherry-pick only security migrations and pure helper modules
Rejected as the final architecture. It would leave the application request path and database acceptance path disconnected from the new server-side limits and evidence contracts.

### C. Integrate the 0.18 security contracts into the 0.20 interfaces
Selected. Preserve 0.20 as the compatibility and feature baseline; port individual primitives, SQL migrations, and conformance tests; then adapt the existing PostgresLedger, enterprise authorization, MCP server, and production host to use them. Resolve overlap by explicit compatibility tests rather than choosing one branch's files wholesale.

## Security and compatibility invariants

- Existing 0.20 public APIs, host settings, lifecycle, SPIRE X.509/JWT flows, Cloudflare trust coordination, and revocation-delivery contracts remain available unless an explicit deprecation test and migration path is added.
- The only action-acceptance path is the new v4 server-validated path; all runtime consumers must call it and no alternate public function may bypass its checks.
- Delegation chains are fully verified, tenant-bound, bounded by the configured maximum hop count, and every child capability is a subset of its parent. Expiry and time checks use server time at the acceptance and execution boundaries.
- Revocation freshness is fail-closed. An executor that has not acknowledged the full current epoch history cannot execute. Replay, duplicate delivery, stale epoch, missing acknowledgement, and history gaps deny execution.
- The live mTLS peer identity is obtained only from trusted ASGI TLS state. JWT-SVID is cryptographically verified against the configured SPIFFE bundle. OAuth subject, tenant, client, audience, token confirmation, and terminal delegation principal are checked as a single binding. X-Forwarded-* and identity headers never create trusted identity.
- Revocation authority is scoped to the tenant, requesting identity, allowed subject types, chain digest, reason, and expiry. A generic service-role credential is not sufficient by itself to authorize arbitrary revocation.
- Receipt and transparency signatures use explicit key IDs and algorithms. Witnesses maintain monotonic tree heads and verify consistency proofs. Witness independence is an operational deployment property; test instances do not count as independent production operators.
- Liability statements are dual-signed, bound to the exact delegation hop and registered terms digest, and immutable after acceptance.
- All migrations are additive and ordered after the existing 0.20 migration history. Never rewrite already-applied migration files. Mirror every migration into the Supabase migration directory and keep the source/mirror contract test current.
- PostgreSQL SECURITY DEFINER functions have explicit safe search_path settings, use schema-qualified objects, and grant EXECUTE only to the intended runtime role. The pgcrypto-in-extensions layout must work without placing a writable schema ahead of trusted objects.
- No production migration, write, deploy, secret operation, or traffic switch occurs in this milestone.

## Main files and responsibilities

- src/ada_ledger/request_path.py: canonical server-side request contract, limits, and delegation attenuation.
- src/ada_ledger/revocation_authority.py: signed, scoped revocation request issuance and verification.
- src/ada_ledger/connection_guard.py: per-request/HTTP2-stream freshness and revoked-connection closure; must compose with existing host middleware.
- src/ada_ledger/receipts.py and signing.py: signed action receipts and signer interface.
- src/ada_ledger/tlog.py and witness.py: signed checkpoints, inclusion/consistency proof verification, independent witness service/client.
- src/ada_ledger/liability.py: bounded COSE/CBOR dual-signature liability statements and verification.
- src/ada_ledger/postgres.py and enterprise_authorization.py: call the sole v4 acceptance interface and bind receipt, liability, revocation, and evidence data transactionally.
- src/ada_ledger/mcp_server.py and host_runtime.py: retain 0.20 runtime composition while adding new proof, epoch, and liability request fields and middleware.
- migrations/ and supabase/migrations/: additive SQL functions/tables, grants, RLS policies, triggers, and migration mirrors.
- tests/: retain 0.20 tests and add tests for each new protocol, tenant, SQL, runtime, and compatibility invariant.
- conformance/ and src/adae_conformance/: preserve the 0.20 four-profile suite and add the 0.18 protocol vector/red-team suite as an additional gate.

## Release gate

A 0.21 candidate is reviewable only when:
- all 0.20 existing tests still pass;
- all new 0.18 core tests pass after being adapted to 0.20 interfaces;
- the clean PostgreSQL 17 Supabase-layout bootstrap and every migration pass from an empty database;
- migration mirrors are byte-identical;
- both conformance suites and all red-team cases pass;
- Cloudflare trust coordinator tests, Wrangler dry-run, SPIRE JWT/X.509 tests, TLS rotation tests, and AWS/Supabase local contract checks pass;
- package wheel and sdist contain all required SQL, schemas, profiles, and CLI entrypoints;
- full installed dependency audit is clean and CycloneDX SBOMs are attached;
- PITR/recovery and restore verification pass on disposable resources;
- the draft PR documents unresolved risks and never describes the build as certified or production-proven.

## Known external validation still required

- Independent protocol and cryptographic design review.
- Independent penetration test and tenant-isolation assessment.
- Two or more separately operated witness services with documented key custody, retention, monitoring, and consistency monitoring.
- Live customer SPIRE/CRL deployment and recovery exercise.
- Production-scale latency/throughput benchmarks and explicit revocation propagation SLOs.
