# ADAE security-engineer evaluation

For a customer considering a paid, customer-controlled staging engagement, see the [controlled staging evaluation protocol](pilot/controlled-staging-evaluation.md). It defines entry gates, customer prerequisites, acceptance tests, stop conditions, and closeout evidence. It is a proposed evaluation plan, not a statement that ADAE is deployed in a customer environment.

This guide is for an engineer who wants to inspect and exercise ADAE on their own machine before discussing an integration. The default path runs locally in Docker; it does not require an ADAE account, a Supabase project, a Cloudflare account, AWS/Azure/Google credentials, or a customer SPIRE deployment.

## What this evaluation runs

The one-command evaluator uses an ephemeral PostgreSQL 17.12 instance and the actual repository test code. It runs:

- JSON Schema/reference-verifier checks, conformance-manifest verification, and the 58-vector 0.21 corpus fingerprint check.
- The full Python/PostgreSQL test and repeated reference-conformance workflow in `scripts/run_verification.sh`.
- The additional CI Supabase-layout integration group against a newly created database built from the committed schema snapshot and migrations.
- The database-backed red-team harness. It first checks legitimate control requests, then attacks replay/nonce use, delegation attenuation, expiry, revocation, cryptographic binding, cross-tenant access, concurrency, transparency and evidence integrity.
- A machine-readable summary with stage statuses and SHA-256 digests for the saved reports/logs.

The PostgreSQL service has no published host port, is reachable only over a private Compose network, and stores data in a temporary filesystem. The evaluator accepts only the internal `postgres` service with the `adae_eval` test database and `postgres` database-administration endpoint. It refuses remote hostnames, other database names, unexpected users, URL query parameters and fragments before connecting. The host wrapper removes the containers, network and volumes on exit, including failure paths.

## Prerequisites

- Docker Engine with Docker Compose v2 or later.
- Git and a POSIX shell (Linux/macOS, or WSL2 with Docker Desktop).
- Internet access on the first run to pull the pinned base images and install the locked/version-constrained Python dependencies during the image build. The test execution itself has no outbound network requirement.

## One-command evaluation

From the repository root:

```bash
scripts/evaluate_security_engineers.sh
```

The command builds the evaluator image, starts the private temporary PostgreSQL service, runs every stage, captures the exit code, and tears the stack down. It does not connect to your existing database, even if `ADA_TEST_DATABASE_URL` is set in your shell; the host wrapper creates a fresh random evaluation password and the container validates both database URLs. The Compose file includes a local-only fallback for the optional dashboard profile; the one-command evaluation wrapper always overrides it with a fresh random password.

Each run replaces only the generated `build/security-engineer-eval/` report directory, so a failed rerun cannot be mistaken for an older successful run. The evaluator process uses a read-only container filesystem; only its ephemeral `/tmp` and the report mount are writable.

Results are saved on the host beneath:

```text
build/security-engineer-eval/
  evaluation-summary.json
  logs/
  benchmark/
  adae-021-conformance-report.json
  supabase-layout-integration.xml
  redteam-report.json
```

The summary reports the package version, commit (when available), PostgreSQL version, stage statuses, report paths, byte counts and SHA-256 digests. Database URLs/passwords are not included in the summary and are redacted from saved command output. The reports are engineering evidence from this run, not signed attestations, a security certification, or an independent audit.

A non-zero exit means a required evaluation stage failed. Inspect `evaluation-summary.json` and the corresponding sanitized log under `logs/`. Re-run from a clean checkout after addressing the failure; do not preserve or reuse the temporary database.

## Optional interactive dashboard

To see the execution/revocation/evidence sequence in a browser:

```bash
docker compose -f compose.security-eval.yml --profile demo up --build -d demo
```

Open `http://127.0.0.1:8765`. Stop it with:

```bash
docker compose -f compose.security-eval.yml --profile demo down
```

**Important:** this dashboard is the existing `adae-demo` simulator. It uses an in-memory fixture ledger and a synthetic fixture workload identity. Payment and cloud operations mutate only local reference objects; they do not call real processors, banks, AWS, Azure, GCP, or a live SPIRE workload API. It is a visual walkthrough of the execution/revocation/evidence concepts, not the production host, the PostgreSQL acceptance path, or proof of real identity possession. The actual database-backed and cryptographic checks are in the evaluation run above.

## Test an independent implementation

The published adapter contract lets an independent implementation receive one probe at a time without receiving the expected verdict in the probe request. Install the package in a separate virtual environment, then expose an adapter factory as `module:function`:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
adae-conformance \
  --profile delegation-chain \
  --target my_adapter:build_target \
  --target-label 'My implementation' \
  --target-version '0.1.0' \
  --environment 'local isolated evaluator' \
  --verbose \
  --json-out build/my-delegation-results.json \
  --junit-out build/my-delegation-results.xml
```

Repeat with `spiffe-jwt-svid`, `cross-layer-binding`, and `revocation-freshness`. The adapter receives synthetic test keys and test-only trust bundles; do not point the runner at production issuer trust or live side-effecting tools. See [CONFORMANCE.md](../CONFORMANCE.md) and [the adapter contract](../conformance/adapter.py) for the exact interface and limitations.

The optional live SPIRE independent-workload exercise is separate and requires root privileges plus downloading the checksum-verified official SPIRE v1.16.0 release:

```bash
scripts/run_live_spire_independent_workloads.sh
```

That test validates distinct client/server workload identities and mTLS against a disposable local SPIRE server/agent. It does not exercise a customer CA rollover or SPIRE-published CRL; those remain separate gates.

## Independent implementation cross-check (Go)

The one-command Docker/PostgreSQL evaluator remains the Python/database assurance path. The separate Go implementation is intentionally exercised as a second executable, not imported into that Python runtime. On a host with Go 1.25 or later, run:

```bash
cd interop/go
go test -count=1 ./...
go vet ./...
go run ./cmd/adae-verify -input testdata/three-hop-valid-request.json
```

The Go test suite compares the independent verifier against all 25 published delegation and attenuation probes and runs local mTLS/JWT-SVID cross-layer integration tests using the official SPIFFE Go SDK. The cross-layer positive test also checks `interop/vectors/cross-layer-binding-v1.json`, which is independently evaluated by the Python reference test `tests/test_cross_layer_interop_vectors.py`. A separate opt-in live test, `scripts/run_live_spire_independent_workloads.sh`, starts disposable SPIRE 1.16.0 server/agent processes and runs Go server/client workloads under distinct UIDs through the actual Workload API socket; it exercises X.509-SVID and JWT-SVID retrieval, mTLS, the three-hop delegation chain and application binding. The same run now replaces the disposable upstream CA, exercises SPIRE's upstream-authority prepare/activate/taint/revoke lifecycle, verifies old/new trust-root overlap and pruning, re-attests the agent, and confirms old workload credentials are rejected while freshly issued SVIDs and the Go cross-layer verifier continue to work. The lab uses a fixed trusted application-principal fixture rather than OAuth. SPIRE's Workload API returned zero CRLs, so live CRL publication/leaf revocation remains open; see `docs/benchmark-evidence/2026-12-02/live-spire-go-ca-rotation-v1.json` and `docs/benchmark-evidence/2026-12-02/live-spire-ca-rotation-v1.json`. The Go code includes fuzz targets for the duplicate-member parser and request decoder; a reviewer can run short local campaigns with `go test -run='^$' -fuzz=FuzzJSONDuplicateDetector -fuzztime=10s` and `go test -run='^$' -fuzz=FuzzRequestParserNeverPanics -fuzztime=10s`. Go validation is separate from `scripts/evaluate_security_engineers.sh` and must be recorded separately in review evidence.

## Current 0.23 local evidence

The latest 2026-12-02 full run recorded in [`security-engineer-evaluation-0.23.json`](benchmark-evidence/2026-12-02/security-engineer-evaluation-0.23.json) is bound to commit `783bd60bc31b4c1cdbee02906d527175e343e5a9aa1485ccfc0531639cb48a05`. All eight evaluator stages passed on disposable PostgreSQL 17.12: 529 tests passed, 13 environment-gated tests skipped and 2 warnings; 97 fresh-schema tests passed; 58/58 protocol vectors passed; all 16 database-backed red-team attacks were blocked; and six conformance profiles produced 474/474 passes over three repetitions. The scoped revocation-request suite produced 66/66 executions (22 cases × 3). See the [benchmark summary](benchmark-evidence/2026-12-02/security-engineer-benchmark-0.23.json), [red-team report](benchmark-evidence/2026-12-02/security-engineer-redteam-0.23.json), [scoped request evidence](benchmark-evidence/2026-12-02/scoped-revocation-request-0.23.json), and [independent live-SPIRE workload/CA-rotation report](benchmark-evidence/2026-12-02/live-spire-independent-workloads-0.23.json). The `20261202001000_revocation_authority_subject_binding.sql` migration is a pending forward migration validated only in the disposable evaluator; it has not been applied to the connected hosted Supabase project.

These are local engineering results, not a third-party security certification or a customer deployment assessment.

## What a passing run establishes

A passing run establishes that this checkout's reference tests, published vectors, PostgreSQL migration-backed integration tests, and scripted adversarial cases matched their current assertions in the disposable environment. A passing adapter profile establishes only that the adapter matched that specific published corpus and target metadata.

It does **not** establish:

- An IETF RFC, Working Group adoption, SPIFFE/SPIRE endorsement, or government procurement approval.
- A third-party security audit, penetration-test certification, formal verification, FIPS validation, FedRAMP authorization, or production readiness.
- Customer-controlled KMS/HSM key custody, a customer's SPIRE trust-domain mapping, live customer CA rollover, or live CRL/OCSP publication.
- Interoperability results against AWS Bedrock AgentCore, Microsoft Entra, Google Cloud, Aembit, or another commercial platform. Those require approved isolated vendor test tenants and the same neutral scenarios on each platform.
- Independent operation of transparency witnesses, production revocation SLAs, multi-region recovery, or production-scale performance.

Use the evaluator summary and raw reports as a reproducible starting point for technical review. Invite reviewers to challenge the protocol, run the same vectors, build their own adapter, and report failures with the exact commit and corpus hash.
