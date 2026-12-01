# ADAE verification record — 2026-12-01

## Scope

This record covers the current local working-tree verification for the ADAE draft branch. It does not certify a production deployment or compare ADAE with a commercial identity platform.

The subsequent SPIRE X.509 and full PostgreSQL verification is recorded in [`spire-x509-live-validation-and-competitive-benchmark-2026-12-01.md`](spire-x509-live-validation-and-competitive-benchmark-2026-12-01.md). That later run used a fresh PostgreSQL 17.12 database, passed 309 Python/PostgreSQL tests, and passed 309/309 conformance vector executions across three repetitions of all four profiles. It also records the live SPIRE v1.16.0 JWT/X.509 Workload API test and the full MCP suite gaps.

## Environment

- Python: 3.11.2
- PostgreSQL: 17.12, fresh disposable test database
- Test host: Linux x86_64 sandbox, 2 vCPU and 8 GiB RAM
- Region label: local sandbox, benchmark label `us-east-1` (not a hosted AWS region)
- ADAE package version label: 0.20.0

## Results

| Gate | Result |
|---|---:|
| Complete Python + PostgreSQL suite | 281 passed; 0 failed; 29.40 s |
| Repository-wide Ruff | Passed |
| Python compile checks | Passed |
| SPIFFE JWT-SVID profile | 22/22 per run; 3 runs |
| Delegation-chain profile | 29/29 per run; 3 runs |
| Cross-layer binding profile | 17/17 per run; 3 runs |
| Revocation freshness profile | 35/35 per run; 3 runs |
| Total measured conformance vectors | 309 passed; 0 failed; 0 adapter errors |

### Per-case latency — ADAE in-process reference verifier

| Profile | p50 | p95 | p99 |
|---|---:|---:|---:|
| SPIFFE JWT-SVID | 0.118 ms | 0.189 ms | 0.438 ms |
| Delegation chain | 0.329 ms | 0.437 ms | 0.678 ms |
| Cross-layer binding | 0.155 ms | 0.547 ms | 0.581 ms |
| Revocation freshness | 0.023 ms | 0.161 ms | 0.207 ms |

The latency percentiles aggregate the per-probe adapter-call durations across three warmed repetitions. The target is ADAE's in-process reference verifier. These figures do not include a network hop, cloud ingress, hosted database round trip, concurrent load, or customer execution adapter. They are not directly comparable to vendor marketing benchmarks or production service SLOs.

## Distributed revocation fault tests added

1. Two separately spawned OS worker processes race for the same pending outbox delivery. Only one receives the lease.
2. A worker process claims a delivery and commits a fake consumer-side effect, then exits with an intentional hard process kill before sending the ADAE acknowledgement.
3. After the lease expires, the crashed worker's stale claim cannot complete; the stale lease is rejected.
4. A second OS process reclaims the delivery and completes the acknowledgement. It replays the consumer-side effect using `(tenant_id, event_digest)` as the idempotency key, so the effect row remains singular.
5. PostgreSQL records two claims, one successful delivery acknowledgement and the recovered outbox state.

## TCP partition and multi-consumer fault test added

A second independent integration scenario uses two separately pooled PostgreSQL worker instances, two TCP consumer backends and fault proxies:

1. The first consumer's request path is black-holed at the TCP proxy. It receives no event and its durable watermark remains at epoch 0.
2. The second consumer has a delayed response on epoch 1, then successfully applies/acknowledges epochs 1 and 2 in order while the first consumer remains partitioned.
3. ADAE reports the first consumer stale and `require_revocation_freshness` fails closed, while the second consumer independently passes the freshness check at epoch 2.
4. After the partition heals, the first consumer applies epoch 1, but the proxy drops the acknowledgement response. ADAE schedules a retry and remains fail-closed.
5. The retry re-delivers epoch 1; the consumer's `(tenant_id,event_digest)` idempotency key prevents a second effect. Only after the epoch-1 acknowledgement is durably accepted does ADAE deliver epoch 2. The consumer reaches a fresh watermark at epoch 2.

The observed backend delivery order for the recovered consumer is `[1, 1, 2]` (the duplicate is the lost-ack retry); unique side-effect application count is exactly one per event. The healthy consumer independently observes `[1, 2]` and reaches epoch 2 before the other consumer recovers. This tests per-consumer order rather than imposing a global total order across fan-out consumers.

This is a deterministic TCP fault-proxy integration test, not a cross-region network partition or a production-network test. Together with the process-kill test it demonstrates at-least-once delivery, stale-worker/lease fencing and consumer-side idempotency; it does not claim exactly-once side effects in arbitrary external systems.

## Reproduction

Use a **new, empty, disposable PostgreSQL database** for each full run. The integration fixture applies the repository's migrations and writes test data; do not point it at customer, staging or production databases.

```bash
python -m pip install -e ".[test,host,spire]"
python -m pip install ruff
export ADA_TEST_DATABASE_URL="postgresql://.../disposable-adae-test"
PYTHON_BIN=.venv/bin/python ADAE_BENCHMARK_REPETITIONS=3 scripts/run_verification.sh
```

The script runs compile checks, Ruff, all pytest tests, warms each profile once, runs the four conformance profiles for the configured number of repetitions, and writes redacted JSON/JUnit reports plus `build/verification/benchmark-summary.json`.

## GitHub CI verification

GitHub Actions run **#111** passed the exact network-fault milestone commit `7aa55027fa43991d2e475866f269d9f0860aada726f7d87c1bfc37a59d8e4f17`. CI reported 263 Python/PostgreSQL tests passed in 18.14 seconds, Ruff and compile checks passed, all 103 conformance vectors passed, and both scoped upstream MCP scenarios passed 1/1 with zero failures and zero warnings.

GitHub Actions run **#113** passed the prior X.509-SVID/execution-boundary commit `e2b62e5eb63f358fa9620fe675a391c690bc1d35fbe650d22765fad1271ecf1f`: 270 Python/PostgreSQL tests, Ruff, compile, all 103 conformance vectors and both scoped MCP scenarios passed. Run **#114** passed its documentation-only follow-up.

## Live X.509-SVID and execution-boundary tests added

The new `ada_ledger.x509_svid.SpiffeX509SvidVerifier` creates a TLS server context pinned to an operator-supplied SPIFFE X.509 trust bundle and requires a client certificate. Its verifier accepts only the live `SSLObject` from that exact context, reads the peer DER certificate from the TLS session, and validates the single SPIFFE URI SAN against the exact configured trust domain and workload ID, certificate validity, leaf CA constraint, digital-signature KeyUsage and client-auth EKU. It returns a `VerifiedSpiffeX509Svid` with serial, validity window and SHA-256 fingerprint.

A real local asyncio TLS server/client fixture verifies: (1) a valid peer succeeds even when the HTTP identity header forges a different SPIFFE ID; (2) a trusted certificate with the wrong SPIFFE ID is rejected; (3) a server-only EKU is rejected; (4) an untrusted issuer is rejected by the TLS handshake; (5) an expired certificate is rejected by the TLS handshake; and (6) a missing client certificate is rejected. These are locally generated PKI fixtures and real local TLS handshakes, not a live SPIRE deployment.

Execution hardening: after the durable execution claim and receipt validation, ADAE revalidates the workload identity outside the adapter exception boundary. If identity revalidation fails before `adapter.execute()` begins, ADAE records a terminal `failed` result (`executor_identity_revalidation_failed`) and confirms the adapter side-effect counter remains zero. Exceptions after adapter invocation begins remain `indeterminate` because an external effect may have occurred.

The production ASGI host now consumes the pinned Anycorn server-generated TLS peer certificate-chain extension and places the independently verified SPIFFE X.509-SVID in trusted ASGI state. The caller-supplied `X-SPIFFE-ID` and forwarded certificate headers are not trusted. CRL/OCSP certificate revocation checking and hot X.509 trust-bundle/server-certificate rotation are not implemented; changes to the served TLS certificate or X.509 CA bundle require a controlled listener restart.


## Production ASGI mTLS transport integration

The production host now supports `ADAE_REQUIRE_MTLS=true`, selecting pinned Anycorn 0.20.1 instead of the default Uvicorn listener. Anycorn requires a TLS client certificate and emits the peer PEM certificate chain in its server-generated ASGI TLS extension. ADAE independently builds and verifies that chain against its pinned SPIFFE X.509 trust bundle, validates the single SPIFFE URI SAN, trust domain, certificate validity, client-auth EKU, digital-signature KeyUsage and configured exact SPIFFE workload allowlist. The verified object is placed in `scope['state']['adae_verified_transport_peer']` before the MCP app receives the request. The ASGI adapter accepts Anycorn 0.20.1's current TLS-extension shape (which omits `spec_version`) only when its TLS version, cipher-suite and server-certificate metadata are present and the peer certificate chain is non-empty. It does not trust identity headers or forwarded certificate headers.

Real Anycorn listener tests cover a valid client with a forged `X-SPIFFE-ID` header, a trusted-but-non-allowlisted workload (HTTP 403 before the inner app is called), and a missing client certificate (TLS handshake rejected). Host configuration tests cover mounted cert/trust/key files and reject group/world-readable private keys. Targeted ASGI/host/Supabase tests: 44 passed.

The transport identity is now bound to a separately verified JWT-SVID, the authenticated OAuth subject and the terminal signed delegation principal on protected MCP authorization/revocation calls. Execution revalidates the current TLS peer/JWT-SVID/OAuth principal and checks it against durable receipt evidence before invoking an adapter. The JWT profile of the SPIRE Workload API now fetches SVIDs and atomically replaces complete trust-bundle snapshots; stale bundle state fails closed. Remaining limits are actual connectivity to a running customer SPIRE agent, X.509 trust-bundle/server-certificate hot reload (controlled listener restart is required), and CRL/OCSP revocation checks.

## Supabase project bootstrap and security verification

The connected project `xmqsatzatgzblfjmzexe` (dashboard label returned by the API: `New-project-Adae`, PostgreSQL 17.12, `us-east-1`) was healthy and empty before bootstrap: no public tables and no migration history. The reviewed 93,020-character Supabase schema snapshot was installed as the initial migration, followed by the seven existing ledger/authorization migrations and two security hardening migrations. The resulting project has 32 ADAE public tables, all 32 with RLS enabled, 32 policies and 37 ADAE functions. All table row counts are zero.

Security verification after migration reported: zero unsafe `SECURITY DEFINER` search paths; zero direct ADAE RPC execution grants to `anon`/`authenticated`; zero client grants on internal ADAE sequences; zero `PUBLIC EXECUTE` default grants for future postgres-owned functions. Supabase's full issue scan returned no warnings after two execution trigger functions were given pinned search paths. The project migration history contains one duplicate idempotent `atomic_revocation_action_linearization` record from a repeated apply; it reapplies `CREATE OR REPLACE` definitions and did not create duplicate objects or alter data.

The repository now has `supabase/config.jsonc` and a `supabase/migrations/` mirror aligned to the exact versions in the hosted migration history. `auto_expose_new_tables=false` is set for local Supabase development. `scripts/verify_supabase_bootstrap.sh` is local-only: it rejects non-local hosts and non-empty public schemas. On fresh disposable PostgreSQL 17.12, it applied the baseline and all source migrations, then passed checks for 32 tables, 32 RLS policies, all-table RLS, safe function paths, least-privilege client grants and hardened default ACLs. CI now runs this bootstrap gate on a separate disposable database. GitHub Actions run #115 passed the 281-test/ASGI/Supabase patch: unit/PostgreSQL tests, Ruff, compile, the clean Supabase bootstrap security gate, all four conformance profiles and both scoped official MCP scenarios passed. GitHub Actions run #117 passed commit `c109e74d32e6d096240458f032f63888a20c98bb9b7b473e3e71a4edb3248cf2`: **300 tests passed in 31.13 seconds**, Ruff and compile passed, the clean Supabase bootstrap gate passed (32 tables, 32 RLS policies, 37 functions), all four conformance profiles passed, and both scoped official MCP scenarios passed.

The ADAE host already accepts `SUPABASE_DB_URL` with `sslmode=verify-full` and a direct/session-pooler endpoint on port 5432. The hosted project database password was not added to source or deployment secrets, and the production ADAE host was not deployed.



## Cross-layer identity enforcement and SPIRE Workload API milestone

The production MCP path can now require a complete binding across four identities/authorities: (1) the client SPIFFE ID authenticated from the live mTLS certificate chain by the Anycorn ASGI transport; (2) a separately signed JWT-SVID fetched/provided for the exact transport audience and verified against the latest JWT trust bundle from the SPIFFE Workload API; (3) the OAuth `AccessToken.subject` verified by the MCP authentication middleware; and (4) the terminal delegatee in the Ed25519-signed ADAE delegation chain. The JWT-SVID subject must exactly match the TLS peer, the configured relay policy must explicitly authorize the peer-to-OAuth-subject pair, and the terminal delegation principal must equal that OAuth subject.

`adae_authorize_action` verifies the full binding before PostgreSQL authorization and stores the identity and delegation evidence in the durable receipt's signed verification record. `adae_check_revocation` verifies the same transport/application identity and supplied delegation chain before checking revocation. `adae_execute_action` re-verifies the live TLS peer/JWT-SVID/OAuth identity on the execution request; the execution gateway then compares it with the persisted receipt peer, subject, delegation-chain digest and relay-policy id/version before any adapter call. The PostgreSQL authorization backend independently rejects direct authorization/revocation calls that omit or mismatch the required binding when production mode is enabled. Missing/stale/mismatched identity evidence fails closed.

The new `ada_ledger.spiffe_workload_api.SpiffeWorkloadApiClient` uses the official SPIFFE Workload API gRPC protocol over a Unix-domain socket. It fetches JWT-SVIDs through `FetchJWTSVID` and watches `FetchJWTBundles`. Every streamed bundle message replaces the complete JWT trust snapshot atomically; key sets are never merged. The client tracks monotonic freshness (30-second default), fails closed when the most recent bundle expires, reconnects the stream with bounded exponential backoff, and closes its gRPC channel/watcher on runtime shutdown. The standard upstream proto, Apache-2.0 license and generated Python/gRPC bindings are checked in; `grpcio==1.86.0` and `protobuf>=7.35.1,<8` are isolated in the optional `spire` extra.

Local adversarial tests cover: valid mTLS peer + JWT-SVID + OAuth subject + delegation chain; forged `X-SPIFFE-ID`; JWT-SVID peer mismatch; JWT-SVID wrong audience; OAuth subject/delegation terminal mismatch; relay-policy denial; stale bundle denial; direct PostgreSQL authorization/revocation calls without binding; receipt evidence persistence and wrong-chain rejection; and execution denial before the adapter when the live identity is absent/mismatched. An in-process async gRPC test service over a local Unix socket proves JWT-SVID fetch, full bundle replacement (`key-1` removed as `key-2` arrives), successful verification under the rotated bundle, and stale-bundle fail-closed behavior. This does not establish connectivity to a running customer SPIRE agent.

The full fresh disposable PostgreSQL 17.12 verification run on 2026-12-01 passed **300 Python/PostgreSQL tests in 32.08 seconds**, repository-wide Ruff and compile checks. The four open profiles were repeated three times: **309/309 vector executions** passed with zero failures and zero adapter errors. Targeted identity/host/MCP/authorization/Workload API regression tests: **116 passed**. Sequential in-process reference-verifier percentiles from this run:

| Profile | p50 | p95 | p99 |
|---|---:|---:|---:|
| SPIFFE JWT-SVID | 0.116 ms | 0.224 ms | 0.402 ms |
| Delegation chain | 0.325 ms | 0.407 ms | 0.696 ms |
| Cross-layer binding | 0.156 ms | 0.501 ms | 0.539 ms |
| Revocation freshness | 0.025 ms | 0.198 ms | 0.806 ms |

These timing figures cover the in-process reference verifier only, not gRPC/UDS latency, live SPIRE, hosted database round trips, cloud ingress, concurrent throughput or customer adapters. The Supabase schema was not changed during this milestone.

### Remaining identity/deployment limits

- The Workload API client currently implements the JWT-SVID/JWT-bundle profile, not X.509 bundle streaming. The Anycorn listener loads its X.509 trust bundle and served server certificate at startup; their rotation requires a controlled listener restart.
- CRL/OCSP certificate revocation checks are not implemented.
- The Workload API gRPC client has been tested against an in-process gRPC test service over a local Unix socket, not a running SPIRE agent in a customer trust domain.
- Root delegation keys and relay policy are host-owned private JSON files loaded at startup. Dynamic signed policy distribution, central policy control, hot policy rotation and two-person policy approval remain open.
- No production ADAE host or customer execution adapter has been deployed; no customer action has been executed.

## Not yet verified

- Host restarts with independent pools under sustained load and crash injection at every durable boundary.
- Full MCP tool-invocation and execution-receipt conformance beyond the two scoped upstream scenarios.
- Hosted end-to-end p50/p95/p99, concurrent throughput, time-to-deny, recovery SLOs and load saturation.
- AWS AgentCore Identity, Google Agent Identity, Microsoft Entra Agent ID, Aembit or other vendor adapters run against the same versioned corpus and equivalent infrastructure.
- Live connectivity to a running customer SPIRE agent; X.509 trust-bundle/server-certificate hot reload and CRL/OCSP revocation handling.
- Dynamic signed policy distribution, central relay-policy control and two-person root-key/policy updates.
- Production ADAE host deployment and connection using a deployment-secret `SUPABASE_DB_URL`.
- Independent third-party security assessment and signed certification report.

The ADAE Supabase project was intentionally bootstrapped with the reviewed initial schema and hardening migrations. No customer records were inserted, and no ADAE host, AWS resource or Cloudflare deployment was created or modified.

## Follow-on X.509 SNI rotation milestone

The follow-on verification ran the complete `scripts/run_verification.sh` pipeline against a new disposable PostgreSQL 17.12 database after implementing SPIRE-backed Anycorn SNI context rotation:

| Gate | Result |
|---|---:|
| Complete Python + PostgreSQL suite | **318 passed**, 0 failed; 32.67 s |
| Repository-wide Ruff and compile | Passed |
| SPIFFE JWT-SVID profile | 22/22 per repetition; 3 repetitions |
| Delegation-chain profile | 29/29 per repetition; 3 repetitions |
| Cross-layer binding profile | 17/17 per repetition; 3 repetitions |
| Revocation-freshness profile | 35/35 per repetition; 3 repetitions |
| Total measured profile executions | **309/309 passed**, 0 failures, 0 adapter errors |

A live disposable SPIRE v1.16.0 server/agent plus Anycorn 0.20.1 smoke test also passed: SNI selected the SPIRE-issued DNS-SAN server certificate, an mTLS protected request was handled with the expected verified peer identity and connection binding, and a client without a certificate was terminated during the TLS handshake. The workload was synthetic, used one identity in both client/server roles, and the SPIRE test environment published no CRLs. CA rollover, pruning, rollback and signed-CRL revocation are covered by synthetic real-socket tests. This is not a customer deployment or independent security certification. See [`spiffe-x509-tls-rotation-v1.md`](spiffe-x509-tls-rotation-v1.md) and the archived live/benchmark JSON evidence under `benchmark-evidence/2026-12-01/`.
