# ADAE verification record — 2026-12-01

## Scope

This record covers the current local working-tree verification for the ADAE draft branch. It does not certify a production deployment or compare ADAE with a commercial identity platform.

## Environment

- Python: 3.11.2
- PostgreSQL: 16, fresh disposable test database
- Test host: Linux x86_64 sandbox, 2 vCPU and 8 GiB RAM
- Region label: local sandbox in `ap-northeast-1`
- ADAE package version label: 0.20.0

## Results

| Gate | Result |
|---|---:|
| Complete Python + PostgreSQL suite | 270 passed; 0 failed; 32.08 s |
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
| SPIFFE JWT-SVID | 0.132 ms | 0.202 ms | 0.490 ms |
| Delegation chain | 0.352 ms | 0.446 ms | 0.660 ms |
| Cross-layer binding | 0.158 ms | 0.574 ms | 0.685 ms |
| Revocation freshness | 0.026 ms | 0.163 ms | 0.215 ms |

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
python -m pip install -e ".[test]"
python -m pip install ruff
export ADA_TEST_DATABASE_URL="postgresql://.../disposable-adae-test"
PYTHON_BIN=.venv/bin/python ADAE_BENCHMARK_REPETITIONS=3 scripts/run_verification.sh
```

The script runs compile checks, Ruff, all pytest tests, warms each profile once, runs the four conformance profiles for the configured number of repetitions, and writes redacted JSON/JUnit reports plus `build/verification/benchmark-summary.json`.

## GitHub CI verification

GitHub Actions run **#111** passed the exact network-fault milestone commit `7aa55027fa43991d2e475866f269d9f0860aada726f7d87c1bfc37a59d8e4f17`. CI reported 263 Python/PostgreSQL tests passed in 18.14 seconds, Ruff and compile checks passed, all 103 conformance vectors passed, and both scoped upstream MCP scenarios passed 1/1 with zero failures and zero warnings.

GitHub Actions run **#113** passed the X.509-SVID/mTLS and execution-boundary milestone commit `e2b62e5eb63f358fa9620fe675a391c690bc1d35fbe650d22765fad1271ecf1f`. CI reported 270 Python/PostgreSQL tests passed in 33.54 seconds, Ruff and compile checks passed, all four conformance profiles passed (103 vectors), and both scoped upstream MCP scenarios passed (1/1 each, zero failures and zero warnings).

## Live X.509-SVID and execution-boundary tests added

The new `ada_ledger.x509_svid.SpiffeX509SvidVerifier` creates a TLS server context pinned to an operator-supplied SPIFFE X.509 trust bundle and requires a client certificate. Its verifier accepts only the live `SSLObject` from that exact context, reads the peer DER certificate from the TLS session, and validates the single SPIFFE URI SAN against the exact configured trust domain and workload ID, certificate validity, leaf CA constraint, digital-signature KeyUsage and client-auth EKU. It returns a `VerifiedSpiffeX509Svid` with serial, validity window and SHA-256 fingerprint.

A real local asyncio TLS server/client fixture verifies: (1) a valid peer succeeds even when the HTTP identity header forges a different SPIFFE ID; (2) a trusted certificate with the wrong SPIFFE ID is rejected; (3) a server-only EKU is rejected; (4) an untrusted issuer is rejected by the TLS handshake; (5) an expired certificate is rejected by the TLS handshake; and (6) a missing client certificate is rejected. These are locally generated PKI fixtures and real local TLS handshakes, not a live SPIRE deployment.

Execution hardening: after the durable execution claim and receipt validation, ADAE revalidates the workload identity outside the adapter exception boundary. If identity revalidation fails before `adapter.execute()` begins, ADAE records a terminal `failed` result (`executor_identity_revalidation_failed`) and confirms the adapter side-effect counter remains zero. Exceptions after adapter invocation begins remain `indeterminate` because an external effect may have occurred.

The current ADAE ASGI host does not expose the transport `SSLObject` to application middleware automatically. Production use therefore still requires a customer-owned TLS transport integration or a separately secured proxy-to-origin identity channel; this patch does not trust forwarded identity headers. The verifier does not yet connect to SPIRE Workload API or implement CRL/OCSP revocation checking.

## Not yet verified

- Host restarts with independent pools under sustained load and crash injection at every durable boundary.
- Live SPIRE Workload API integration and production mTLS transport wiring into the ADAE ASGI host; local TLS-socket X.509-SVID verification is now covered.
- Full MCP tool-invocation and execution-receipt conformance beyond the two scoped upstream scenarios.
- Hosted end-to-end p50/p95/p99, concurrent throughput, time-to-deny, recovery SLOs and load saturation.
- AWS AgentCore Identity, Google Agent Identity, Microsoft Entra Agent ID, Aembit or other vendor adapters run against the same versioned corpus and equivalent infrastructure.
- Independent third-party security assessment and signed certification report.

No production service, Supabase project, AWS resource or Cloudflare deployment was created or modified during this verification.
