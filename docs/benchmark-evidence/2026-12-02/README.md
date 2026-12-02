# ADAE 0.23 local evidence pack — 2026-12-02

**Implementation source commit:** `90c04d1713864e66e198506589a7c72ca75609a8bc0d474570f9a04846484866`

This pack records repeatable local engineering checks for the scoped revocation-request and durable epoch-chain milestones. It is not a third-party security certification, IETF endorsement, customer deployment or production performance report.

## Contents

- [`scoped-revocation-request-0.23.json`](scoped-revocation-request-0.23.json) — earlier commit-bound Go/Python request-profile evidence (source commit `783bd60`).
- [`revocation-epoch-chain-0.23.json`](revocation-epoch-chain-0.23.json) — latest commit-bound Go/Python request and epoch-chain evidence, full evaluator, benchmark, red-team and staged-root live SPIRE summary.
- [`security-engineer-evaluation-0.23.json`](security-engineer-evaluation-0.23.json) — full isolated PostgreSQL 17.12 evaluator report and hashed artifact inventory.
- [`security-engineer-benchmark-0.23.json`](security-engineer-benchmark-0.23.json) — seven open conformance profiles, each repeated three times.
- [`security-engineer-redteam-0.23.json`](security-engineer-redteam-0.23.json) — database-backed attack report.
- [`live-spire-independent-workloads-0.23.json`](live-spire-independent-workloads-0.23.json) — disposable SPIRE 1.16.0 server/client workload, Go cross-layer and CA rollover evidence.
- [live-spire-durable-certificate-revocation-v1.json](live-spire-durable-certificate-revocation-v1.json) — live durable certificate-fingerprint revocation, keep-alive socket teardown and fresh-connection denial using post-rotation SPIRE SVIDs.

## Results

- PostgreSQL evaluator: **8/8 stages passed**; **538 passed, 13 skipped, 2 warnings**; 97/97 fresh-schema tests; 58/58 open 0.21 protocol vectors.
- Database-backed red team: **16/16 attacks blocked**, zero escapes, all control checks passed.
- Seven conformance profiles, three repetitions: **522/522** measured executions. The `adae.revocation-request.v1` suite contributed **22/22 per run; 66/66 total**, and `adae.revocation-epoch-chain.v1` contributed **16/16 per run; 48/48 total**.
- Independent Go request verifier: **22/22** shared vectors; independent epoch-chain verifier: **16/16**, including cross-language chain-digest parity. Module verification, race tests and vet passed; Go package statement coverage 81.0%; bounded request/epoch parser fuzz campaigns passed.
- Live SPIRE: distinct server/client UIDs 2201/2202, distinct SPIFFE IDs, actual Workload API X.509/JWT-SVID retrieval, mTLS, Go cross-layer request before/after CA rotation, overlap/pruning and old-credential rejection passed.
- Live ADAE certificate revocation: two requests on one real mTLS keep-alive socket passed before revocation; the certificate-bound durable event committed at epoch 1; the active socket was closed; a fresh TLS handshake succeeded but its protected request received 403 connection_revoked before application execution.

## Boundaries and open gates

- The benchmark measures the local Python reference target in Docker Compose, not Go production throughput or end-to-end service latency.
- The SPIRE lab was disposable (`example.org`) and used the staged shared `/tmp` worker root for UID-isolated server/client processes. It published **zero CRLs**; CRL-based leaf revocation remains untested.
- The SPIRE lab was disposable (example.org) and used a staged shared temporary worker root for UID-isolated server/client processes. It published **zero CRLs**; native SPIRE Workload API CRL publication and TLS-layer CRL leaf rejection remain untested. The new live test proves ADAE durable certificate-fingerprint revocation at the application/connection-guard layer, not native CRL revocation.
- The pending `20261202001000_revocation_authority_subject_binding.sql` migration was applied only to the disposable evaluator database. It has **not** been applied to hosted Supabase.
- PostgreSQL independently binds tenant authority key ID, JWK thumbprint and issuer subject, and enforces tenant/JTI uniqueness. It does not independently parse delegated chains; the trusted verifier service must verify them before calling the restricted append function.
- No customer trust domain, hosted service, cloud credential or commercial provider tenant was used.
