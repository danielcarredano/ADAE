# ADAE 0.21 Integration-Hardening Verification Record

**Date:** 2026-12-02  
**Candidate:** `0.21.0`  
**Base feature line:** `milestone/audit-hardening-v1` at `f38100a4c3795e3ab2afab35e7a78a125669720f20e71f96440bae71dfebe794`  
**Implementation branch:** `milestone/0.21-integration-hardening-v1`  
**Status:** locally verified integration candidate; hosted GitHub Actions and independent external assessment still pending.

## Executive result

ADAE 0.21 combines the 0.20 distributed-runtime feature line with the 0.18 hardened request/identity/revocation/provenance/liability contracts. The existing Cloudflare trust coordinator, revocation outbox and acknowledgement model, OIDC/SPIFFE JWT-SVID, mTLS/X.509-SVID verification, SNI certificate rotation, customer host lifecycle, RDS IAM path, and recovery tooling were preserved. The 0.18 security APIs and migrations were added beside or behind those interfaces rather than copying conflicting host/runtime modules wholesale.

The branch is **not yet a customer production release or security certification**. Local tests, disposable PostgreSQL exercises, dependency scans, conformance vectors, and red-team cases passed as listed below. The final branch has not yet been pushed for hosted GitHub Actions in this verification record, and independent protocol review and penetration testing have not been performed.

## Integrated security and product changes

1. **Single action acceptance path:** `PostgresLedger.accept_request()` invokes `public.ada_accept_action_v4(jsonb)`. Legacy v3 acceptance arguments and entrypoints are no longer used by the 0.21 Python runtime; the migration revokes `service_role` EXECUTE on the v3 RPC. The runtime readiness check requires the v4 function/grant and rejects a still-executable v3 RPC.
2. **Server-derived delegation constraints:** the canonical verifier checks signed envelope ancestry, root-key trust, tenant, hop depth, scope and capability attenuation, amount/currency bounds and expiry. Callers no longer get to assert trusted digests or ceilings by passing `delegations`/`revoked_digests` lists.
3. **Replay and revocation:** the terminal delegatee proof JWS `jti` is the one-time nonce. The SQL primary key `(tenant_id, nonce)` is the replay arbiter. The caller-observed revocation epoch is required; stale/missing epochs, missing executor acknowledgements, scoped revoked subjects and revocation between acceptance and execution deny.
4. **Dual-layer request identity:** the existing 0.20 network trust path remains. The application request adds a terminal delegatee proof over tenant/action/resource/audience/chain digests; when OAuth supplies `cnf.x5t#S256`, the proof is bound to the verified transport certificate thumbprint. Trusted transport identity comes only from server-verified TLS state, not request headers.
5. **Receipts, provenance, witness and liability:** the ledger writes signed receipt/transparency references, verifies evidence, supports witness checkpoints and checks dual-signed cross-organization liability statements bound to exact delegation hops and registered terms.
6. **Durable signing:** production runtime construction requires an injected Ed25519 signer with a stable key ID and matching Ed25519 JWK. No ephemeral receipt-signing key is generated. A KMS-backed signer is available for deployment injection; no customer KMS key was provisioned or exercised in this lab.
7. **Connection-level revocation:** the new ASGI guard is opt-in, requires mTLS and a registered SPIFFE trust-domain-to-tenant mapping, checks each HTTP request, and uses `adae.close_connection` when the target ASGI server provides it. With no close hook, subsequent requests are denied but in-flight HTTP/2 stream termination is not guaranteed.
8. **Database migrations:** eight additive 0.21 migrations follow the 0.20 migration history; the existing 0.20 migration files were not rewritten. The root migration set has 21 SQL files. The declared Supabase source/mirror mapping tests pass; the Supabase migration directory also retains historical platform-specific migration entries not present in the root migration directory.

## Verification performed

### Python and PostgreSQL

| Verification | Result |
|---|---:|
| Full Python suite on a fresh blank PostgreSQL 17 database | **488 passed, 13 skipped, 0 failed** |
| Skipped tests | DB-schema-gated checks; run in the fully migrated schema phase below |
| 0.21 Supabase-layout H1-H6, v4 request, tenant/RLS/ACL, binding, revocation, evidence and conformance tests on a fresh migrated PostgreSQL 17 schema | **97 passed, 0 skipped, 0 failed** |
| 0.20 PostgreSQL concurrency regression suite on a separate blank PostgreSQL 17 database | **25 passed** |
| Host application / optional connection-revocation tests | **17 passed** |
| Host runtime / durable signer injection tests | **16 passed** |
| Enterprise authorization and proof-of-possession tests | **22 passed** |
| MCP liability/epoch/proof argument integration tests | **23 passed** |
| PostgreSQL runtime schema-readiness and v4 ACL tests | **9 passed** |
| Ruff over `src`, `tests`, and `conformance` | Passed |
| `compileall` over `src`, `tests`, and `conformance` | Passed |
| `git diff --check` | Passed |

The migrated schema contained **42 ADAE tables, all 42 with RLS enabled**; 41 had policies (the internal TUS checkpoint table intentionally has no client policy). The nine new receipt, trust-domain, workload-binding, revocation-authorization, log-checkpoint and liability tables are PostgreSQL-owned, have tenant-membership-scoped read policies, and expose no direct write privilege to `anon`, `authenticated` or `service_role`. The v4 accept RPC is executable by `service_role`; v3 acceptance is not. The new high-risk SECURITY DEFINER RPCs pin `search_path` to `pg_catalog, pg_temp`.

### Conformance and adversarial tests

| Suite | Result |
|---|---:|
| Existing 0.20 SPIFFE JWT-SVID profile | Passed |
| Existing 0.20 delegation-chain profile | Passed |
| Existing 0.20 cross-layer-binding profile | Passed |
| Existing 0.20 revocation-freshness profile | Passed |
| **Existing 0.20 total** | **103/103 passed** |
| New 0.21 protocol vectors: attenuation, binding, checkpoints, delegation, liability, receipts, revocation | **58/58 fingerprints reproduced; 58/58 passed** |
| New 0.21 database-backed red-team harness | **16/16 attacks blocked; legitimate control passed** |

The replay attack is enforced by the database nonce uniqueness constraint; the enterprise backend now translates a duplicate proof `jti` into a stable `replay_detected` denial. Red-team cases include replay, scope widening, ceiling inflation, expiry, revoked parent/key, revoked keep-alive connection, invalid algorithm/key selection, SVID audience swap, cross-tenant root, concurrent double spend, transparency split view, witness quorum, unsigned receipt and missing cross-org signature.

### Cloudflare Worker

- Wrangler: `4.170.0`; Node: `22.23.5`; npm: `11.6.4`.
- Worker tests: **15 passed**.
- `npm audit --audit-level=high`: **205 dependency records, 0 vulnerabilities** (0 critical/high/moderate/low).
- CycloneDX Worker SBOM: **130 components**.
- `wrangler deploy --dry-run`: passed; no deployment occurred.

### Dependency and packaging

- Full Python development/test environment: **89 third-party packages audited, 0 known vulnerabilities**.
- Clean installed-wheel runtime/MCP environment: **59 third-party packages audited, 0 known vulnerabilities**.
- `cryptography==51.0.0`, `pip==26.3`, `setuptools==84.2.1` used in the verified environment.
- CycloneDX Python SBOM generated for the full environment.
- Built wheel `agent_delegation_attestation_ledger-0.21.0-py3-none-any.whl` and source distribution.
- The wheel contains the PEP 561 `py.typed` marker, 22 root SQL migration files (including the pending authority-binding forward migration, not yet applied to hosted Supabase), the baseline schema, new protocol schemas, both conformance packages/vector sets, red-team harness and SQL stub, and both legacy/new conformance entrypoints.
- Installed the built wheel in a clean virtual environment from outside the source tree; package imports, `py.typed`, and entrypoint metadata were verified; `pip check` passed; the installed 0.21 conformance CLI reproduced and passed 58/58 vectors.

### Recovery exercise

The encrypted physical backup/WAL/PITR drill passed on a single disposable PostgreSQL 17.12 container:
- Four encrypted artifacts, **54,404,186 bytes** total.
- Restored the two expected pre-target events and excluded the post-target event.
- Recovery promoted successfully; measured lab restore time **1.2851 seconds**.
- The drill recorded an intentional recovery gap of **2.0282 seconds**.

This is a local recovery-mechanics test only. The key was ephemeral/local, WAL and backup lived in temporary storage, and there was no external KMS custody, object lock, retention policy, multi-region replication or independent restore host. The measured duration is **not** a production RTO/SLA.

### Additional static checks

- High-confidence credential/private-key pattern scan over 254 tracked/source/test/workflow/migration/document/Worker files: **0 candidates**.
- Bandit over 16,195 Python LOC: **0 high-severity**, 1 medium-severity B104 warning for the documented container host default `HOST=0.0.0.0`. This is an intentional container bind default; edge authorization is enabled by default and requires a 32-character shared secret when used. Operators must set network policy and ingress correctly. This warning remains recorded rather than suppressed.
- The connected Semgrep organization did not expose scan operations on its current plan; no Semgrep scan is claimed.

## Reproducible artifact digests

| Artifact | SHA-256 |
|---|---|
| Full Python `pip-audit` JSON | `a38e0755a0ee040783883f88408cdde60393f0038afe8d9e4980caea55a0eb4f` |
| Full Python CycloneDX SBOM | `32c8353437c35d6b61cdb6a3db9d1aee2f58d326425b4e265452658a896cafef` |
| Worker CycloneDX SBOM | `002f2bc34bd0011ecd6724b580ee9cb1da853bf3da423159cd0c558297b5b77e` |
| 0.21 conformance report | `d99e5982daf9cfb871a74abd5c714e3fceb7deb7c6e62935c3301e7b02cc3bcd` |
| 0.21 red-team report | `7392839aaa7ad8e04f927cf41f3fbb9a700e659ba0ae7febf3066594e1a6e848` |
| Encrypted PITR drill report | `ccf01b20edc9de2c7af75a5088ae4859d6346a87d3ca910dbd862ec3dae0dae1` |
| 0.21 wheel | `86808d5322475bba01355bbe6de1072532a06063f310234bc0826b2bd596a5c6` |
| 0.21 sdist | `a106f05d533057375bd17dd7f6904a5dc0c456f55ad85c68a8ebd493aa1a1f9d` |
| Worker npm audit JSON | `bf047e2724861851efdb03987c8197caa031542e4c698b68f36f5b7f4d128f7e` |

## Operational constraints and remaining external gates

1. **Hosted CI pending:** the 0.21 workflow files parse as valid YAML and their constituent checks passed locally, but this candidate branch has not yet been pushed for a hosted GitHub Actions run. Hosted workflow results are not claimed here.
2. **Independent protocol review:** not performed. An independent cryptographic/protocol review must assess delegation attenuation, proof-of-possession, cross-layer identity, epoch semantics, witness consistency and liability binding.
3. **Independent penetration testing:** not performed. Tenant isolation, SQL grants, replay/race handling, trusted proxy configuration, and HTTP/2 lifecycle need an external assessment.
4. **Independent witnesses:** tests exercise witness behavior and quorum rules locally; there are not yet two or more production witnesses controlled by separate operators with independently managed keys, monitoring and consistency checks.
5. **Customer KMS and key lifecycle:** runtime now requires a stable injected Ed25519 signer, but no customer-owned KMS key, key-rotation ceremony or production custody policy was exercised.
6. **Live customer SPIRE/CRL:** target-customer workload API, CA/bundle rotations, CRL policy, and failover behavior need a live integration exercise.
7. **Connection close semantics:** the guard closes connections only when the serving ASGI server exposes its `adae.close_connection` extension. In-flight HTTP/2 stream interruption is not guaranteed without a target-server adapter.
8. **Scale and SLOs:** production-load P50/P95/P99, throughput, revocation propagation lag, witness availability, queue backlog and recovery RTO/RPO have not been established.
9. **Cloud deployment:** the Cloudflare Worker only passed local tests and a Wrangler dry-run. No production deployment, secrets, hostname, traffic or production database changes occurred.
10. **Licensing:** the 0.21 branch retains the proprietary licensing posture; no PR #11 Apache-2.0 license change was imported.

## Safety and change boundary

All PostgreSQL exercises used disposable local databases/containers. No production DDL or DML, customer traffic, credential rotation, AWS KMS key creation, Cloudflare deploy, host activation, branch merge, or production secret operation was performed. The implementation branch remains a draft integration candidate pending hosted CI and review.
