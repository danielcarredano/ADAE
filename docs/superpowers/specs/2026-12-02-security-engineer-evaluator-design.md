# Security Engineer Self-Hosted Evaluation Kit — Design

**Status:** implementation baseline for ADAE milestone 0.22

## Intent

Give an independent security engineer a safe, reproducible way to inspect and exercise ADAE from their own machine or CI runner, without an ADAE account, customer database, cloud credentials, or trust in an ADAE-hosted service. The evaluator should be able to inspect the source, run the actual repository test/conformance suites, exercise database-backed adversarial cases, and retain machine-readable results.

## Current state

- `adae-demo` serves an interactive dashboard, but it intentionally uses an in-memory fixture ledger and a synthetic `VerifiedSpiffeJwtSvid`. It is a visual simulation, not proof of the production PostgreSQL acceptance path or real SPIFFE possession.
- `adae-conformance` runs four published reference profiles; `adae-conformance-021` runs the current protocol vector corpus.
- `adae-redteam --bootstrap` creates a fresh Supabase-layout database from the committed snapshot/migrations, runs a positive control plus adversarial attacks, and drops the database unless `--keep` is supplied.
- `scripts/run_verification.sh` already runs static checks, the Python/PostgreSQL suite, and repeated conformance measurements, but requires a disposable PostgreSQL database supplied by the caller.
- `Dockerfile` is for the production host and requires a trusted customer runtime factory; it is not the local demo image.

## Goals

1. Provide one host command that launches an isolated Docker Compose evaluation and returns its exit status.
2. Run against a disposable PostgreSQL 17 instance with no database port published to the host and no persistent database volume.
3. Run manifest/schema/vector checks, full Python/PostgreSQL verification, the fresh migrated-schema integration set, and the database-backed red-team harness.
4. Save logs, conformance reports, red-team results, and a machine-readable summary beneath `build/security-engineer-eval/` on the evaluator's machine.
5. Provide an optional loopback-only dashboard profile for the existing simulator, with explicit warnings that it is not the production authorization service.
6. Document how a third party supplies an adapter to run ADAE's published vectors against their own implementation without receiving expected decisions inside individual probes.
7. Keep external cloud integrations opt-in. No AWS, Entra, Google, Aembit, Cloudflare account, customer SPIRE agent, or production secret is required for the default evaluation.

## Non-goals

- Starting a customer-ready production deployment or creating cloud infrastructure.
- Presenting the in-memory dashboard as the real PostgreSQL-backed production service.
- Claiming full MCP certification, IETF adoption, SPIFFE endorsement, independent security certification, or commercial-vendor superiority.
- Running destructive tests against any user-supplied, hosted, or production database.
- Automating IETF submission, Slack posting, or partnership outreach.

## Approaches considered

1. **CLI-only instructions.** Reuse `scripts/run_verification.sh`, `adae-conformance`, and `adae-redteam` with a separately provisioned PostgreSQL instance. This is the smallest change but pushes database setup, migration lifecycle, cleanup, and report collection onto each evaluator.
2. **Docker Compose evaluator plus optional dashboard (selected).** Pin a disposable PostgreSQL 17 image, run the real test/conformance/red-team workflow in an isolated evaluator container, persist only reports to a host directory, and offer the existing simulator as a separately selected loopback-only profile. This gives a clean-clone path without making the simulator carry production claims.
3. **Full production-like host stack.** Bootstrap a demo tenant, test issuer, receipt key, customer host factory, MCP server and durable PostgreSQL-backed service in Compose. This is a larger integration project and risks creating a misleading fake of customer identity/KMS/adapter configuration; it should follow only after the evaluator kit proves the reference behavior and a separately versioned test-host factory is designed.

The selected design is approach 2. It maximizes reproducibility while keeping the difference between the local simulator, the reference implementation, and a customer production integration explicit.

## Architecture and behavior

- `compose.security-eval.yml` defines `postgres` and `evaluator` services under an `evaluate` profile. The database uses PostgreSQL 17.12, an ephemeral data directory, a private internal Compose network, and no host port mapping. The evaluator accepts only the expected Compose service/database URLs (`postgres/adae_eval` and `postgres/postgres`) so an accidental production DSN is rejected before tests start.
- `Dockerfile.security-eval` installs the project with `[test,host,spire]` extras plus Ruff. It is separate from the production `Dockerfile`.
- `scripts/evaluate_security_engineers.sh` creates the host report directory, passes the caller's numeric UID/GID to the evaluator, runs Compose with `--abort-on-container-exit` and `--exit-code-from evaluator`, and always tears the disposable stack down with volumes.
- `tools/security_engineer_eval.py` checks the database endpoints/version, executes static/schema/vector checks, `scripts/run_verification.sh`, the fully migrated Supabase-layout integration group using `tests/supabase_layout.py`, and `adae-redteam --bootstrap`. It writes per-stage logs and a summary containing version, environment boundaries, counts, report hashes, and explicit limitations. It never prints connection URLs.
- The `demo` profile builds the existing `Dockerfile`, runs `adae-demo`, and binds only `127.0.0.1:8765`. Documentation labels it a simulator with fixture identity and in-memory state.
- The adapter guide documents `adae-conformance --target module:function` for external implementations. The expected result is not passed into the target adapter; each external evaluation must use test-only keys and side-effect-free adapters.

## Security constraints

- The default evaluator must reject database URLs whose host/database/user do not match the Compose-only values; no external-database override is provided in the one-command path.
- The PostgreSQL service is reachable only on the private Compose network, has no host port, and stores data in an ephemeral filesystem. The host wrapper supplies a fresh random password on every evaluation; the local fallback exists only to allow the separate demo profile to parse the Compose file.
- The evaluator runs with UID/GID 10001, all Linux capabilities dropped, `no-new-privileges`, a read-only root filesystem, and an ephemeral writable `/tmp`.
- The host runner clears only `build/security-engineer-eval/` before each run and always removes the evaluator stack on exit or signal, so old success reports cannot be mixed with a later failed run.
- The evaluator's output mount contains test reports only; no private key, SVID/JWT, customer data, cloud credential or database dump is exported.
- The local demo publishes only to loopback and states that it performs no real payment or cloud operation.
- The host wrapper tears down services and volumes even when an evaluation stage fails.
- Live SPIRE, CRL publication, CA rollover, and cloud-provider adapter testing remain opt-in separate exercises and are not implied by the default report.

## Acceptance criteria

1. `docker compose -f compose.security-eval.yml --profile evaluate config --quiet` succeeds.
2. The evaluator rejects missing or non-Compose database URLs before making a database connection.
3. The host wrapper runs the full evaluation with PostgreSQL 17, propagates failure status, and tears down the database container/volume after both success and failure.
4. A passing run emits a summary JSON, benchmark/conformance reports, fresh-schema integration log, red-team report, and SHA-256 digests beneath `build/security-engineer-eval/`.
5. The optional demo profile is reachable only at `127.0.0.1:8765` and visibly identifies itself as a local simulation.
6. CI validates the evaluator shell, Compose configuration, evaluator Python compile, and the tests for DSN/report handling.

## Known limitations to disclose to evaluators

The default kit validates the repository reference implementation, its local PostgreSQL schema, conformance profiles and synthetic red-team identities. It does not independently verify real-world SPIFFE possession, a customer's SPIRE CA rotation/CRL publication, production KMS/HSM custody, cloud-provider tenant interoperability, independent witness administration, full MCP behavior, or production-scale latency. Those require separate test tenants, deployment-specific adapters and external review.
