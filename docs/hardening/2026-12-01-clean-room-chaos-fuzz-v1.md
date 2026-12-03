# ADAE clean-room chaos, rotation and parser hardening v1

**Date:** 2026-12-01
**Milestone branch:** `milestone/clean-room-chaos-fuzz-v1`
**Purpose:** demonstrate repeatable local verification without cloud accounts, vendor credentials, customer data, or production resource changes.

## Environment and isolation

- A fresh, disposable PostgreSQL 17.12 container with a tmpfs data directory was used for integration tests and bootstrap validation.
- No AWS account, AWS role, Supabase database, Cloudflare Worker, Microsoft tenant, Google project, Aembit tenant, or vendor API credentials were used.
- The MCP protocol host bound only to `127.0.0.1`, used a synthetic five-minute bearer token, and had a backend that throws if authorization or revocation state is invoked during protocol discovery.
- The PostgreSQL container and loopback MCP host were stopped after the test runs.

## Results

| Area | Test load | Result |
|---|---:|---|
| Python test suite | Full suite on disposable PostgreSQL 17.12 | 350 passed |
| Parser / verifier property fuzzing | 3,050 generated cases across 8 Hypothesis properties | 0 failures |
| Concurrent TLS / SVID rotation | 512 separate mTLS requests; 32 simultaneous request tasks; 8 server-SVID refreshes | 512 successful, no mixed identity or TLS failures |
| Workload API outage | 12 new connections after identity snapshot invalidation | All rejected; stale identity not served |
| Database budget race | 16 concurrent consumers of a shared one-call delegation budget | Exactly 1 accepted; 15 rejected; usage and accepted-action rows both equal 1 |
| Clean Supabase bootstrap | Fresh local DB; all migrations and security checks | 32 tables, 32 RLS policies, 37 functions; passed |
| Conformance profiles | 4 open profiles, 3 repetitions each | 309/309 vectors passed; zero failures or adapter errors |
| Official MCP conformance | `server-initialize` and `tools-list` | 2/2 scenarios passed; zero warnings |
| Static checks | Ruff and Python compileall | Passed |

The TLS stress test exercises an actual loopback TLS listener and real mTLS handshakes while an in-memory Workload API fixture rotates the server SVID. It is deliberately distinguished from an SPIRE agent-under-load test; live SPIRE integration/CA rollover evidence is retained separately in the prior milestone.

## Fixes surfaced by fuzzing

1. Strict JSON integer tokens above JavaScript's safe-integer boundary are now interpreted using RFC 8785's IEEE-754 binary64 number model. This stabilizes the canonicalization round trip for integral floating-point values. Python integer inputs supplied directly to `canonicalize_json` still reject lossy integers; exact large IDs and monetary values must be strings.
2. JWT-SVID JOSE `alg` and `typ` headers are explicitly type-checked before membership tests, so malformed nested JSON values produce protocol errors rather than leaking Python type exceptions.
3. Evidence verification now validates delegation digest member types and execution-attempt status types before set membership / hashing.

## Conformance results and benchmark boundary

The four open ADAE reference conformance profiles each passed three repetitions: SPIFFE JWT-SVID (66), delegation chain (87), cross-layer binding (51), and revocation freshness (105). These are local in-process reference-verifier timings; they are **not** end-to-end service latency, network latency, hosted database latency, or comparative vendor benchmark results.

The 11-scenario provider-neutral corpus for AWS Bedrock AgentCore, Microsoft Entra, Google Workload Identity Federation, and Aembit remains a credential-free plan. No vendor tenant was configured or modified. These results therefore establish ADAE's deterministic local baseline, not that ADAE outperforms any vendor product.

## Repeat the run

Install the project test extras and Ruff, start a fresh local PostgreSQL 17 database, set `ADA_TEST_DATABASE_URL` to that disposable database, then run:

```bash
ruff check .
python -m compileall -q src tests scripts
pytest -q -rs --hypothesis-show-statistics
ADAE_BENCHMARK_REPETITIONS=3 scripts/run_verification.sh
```

The separate bootstrap check must target another empty, disposable local database only:

```bash
ADAE_BOOTSTRAP_DATABASE_URL=postgresql://.../empty_test_db scripts/verify_supabase_bootstrap.sh
```

The GitHub Actions workflow now runs on every push and pull-request target branch, including stacked milestone PRs, and runs the fuzz/rotation test subset before the full suite.

## Remaining gates

This is not a claim of full production readiness. Remaining gates include: production-scale soak and resource-limit testing; multi-node PostgreSQL failover and regional recovery; true SPIRE Workload API stress under simultaneous CA overlap/pruning and CRL distribution; real, tenant-approved live provider runs; end-to-end hosted latency/throughput measurements; a clean-room security review; independent penetration testing; and operational monitoring/alerting with a customer staging deployment.
