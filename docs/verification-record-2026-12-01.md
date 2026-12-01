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
| Complete Python + PostgreSQL suite | 262 passed; 0 failed; 8.78 s |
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
| SPIFFE JWT-SVID | 0.133 ms | 0.227 ms | 0.521 ms |
| Delegation chain | 0.348 ms | 0.458 ms | 0.783 ms |
| Cross-layer binding | 0.180 ms | 0.550 ms | 0.609 ms |
| Revocation freshness | 0.027 ms | 0.218 ms | 0.855 ms |

The latency percentiles aggregate the per-probe adapter-call durations across three warmed repetitions. The target is ADAE's in-process reference verifier. These figures do not include a network hop, cloud ingress, hosted database round trip, concurrent load, or customer execution adapter. They are not directly comparable to vendor marketing benchmarks or production service SLOs.

## Distributed revocation fault tests added

1. Two separately spawned OS worker processes race for the same pending outbox delivery. Only one receives the lease.
2. A worker process claims a delivery and commits a fake consumer-side effect, then exits with an intentional hard process kill before sending the ADAE acknowledgement.
3. After the lease expires, the crashed worker's stale claim cannot complete; the stale lease is rejected.
4. A second OS process reclaims the delivery and completes the acknowledgement. It replays the consumer-side effect using `(tenant_id, event_digest)` as the idempotency key, so the effect row remains singular.
5. PostgreSQL records two claims, one successful delivery acknowledgement and the recovered outbox state.

This is a realistic lost-ack/process-crash test. It intentionally demonstrates at-least-once transport with idempotent consumer processing; it does not claim that ADAE can guarantee exactly-once side effects in arbitrary external systems. TCP partition injection, delayed/reordered multi-consumer delivery and host restarts under sustained load remain open.

## Reproduction

Use a **new, empty, disposable PostgreSQL database** for each full run. The integration fixture applies the repository's migrations and writes test data; do not point it at customer, staging or production databases.

```bash
python -m pip install -e ".[test]"
python -m pip install ruff
export ADA_TEST_DATABASE_URL="postgresql://.../disposable-adae-test"
PYTHON_BIN=.venv/bin/python ADAE_BENCHMARK_REPETITIONS=3 scripts/run_verification.sh
```

The script runs compile checks, Ruff, all pytest tests, warms each profile once, runs the four conformance profiles for the configured number of repetitions, and writes redacted JSON/JUnit reports plus `build/verification/benchmark-summary.json`.

## Not yet verified

- Current draft PR CI after these additions (the previous green 260-test run predates them).
- Deterministic network partition, delay, reordering and multi-consumer fault injection.
- X.509-SVID/mTLS peer extraction from a real TLS socket and SPIRE integration.
- Full MCP tool-invocation and execution-receipt conformance beyond the two scoped upstream scenarios.
- Hosted end-to-end p50/p95/p99, concurrent throughput, time-to-deny, recovery SLOs and load saturation.
- AWS AgentCore Identity, Google Agent Identity, Microsoft Entra Agent ID, Aembit or other vendor adapters run against the same versioned corpus and equivalent infrastructure.
- Independent third-party security assessment and signed certification report.

No production service, Supabase project, AWS resource or Cloudflare deployment was created or modified during this verification.
