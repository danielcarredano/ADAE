# ADAE 0.23 local evidence pack — 2026-12-02

**Implementation source commit:** `90c04d1713864e66e198506589a7c72ca75609a8bc0d474570f9a04846484866`

This pack records repeatable local engineering checks for the scoped revocation-request and durable epoch-chain milestones. It is not a third-party security certification, IETF endorsement, customer deployment or production performance report.

## Contents

- [`scoped-revocation-request-0.23.json`](scoped-revocation-request-0.23.json) — earlier commit-bound Go/Python request-profile evidence (source commit `783bd60`).
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:0ccf6765233d285fe93cb7a178c9e9adcd9852587d9f6aafff3891388aaadfde -->

The `revocation-epoch-chain-0.23.json` summary referenced by this pack is missing from the repository. The individual reports listed below remain available.

<!-- /coderabbit-ai-generated:v1 -->
- [`security-engineer-evaluation-0.23.json`](security-engineer-evaluation-0.23.json) — full isolated PostgreSQL 17.12 evaluator report and hashed artifact inventory.
- [`security-engineer-benchmark-0.23.json`](security-engineer-benchmark-0.23.json) — seven open conformance profiles, each repeated three times.
- [`security-engineer-redteam-0.23.json`](security-engineer-redteam-0.23.json) — database-backed attack report.
- [`live-spire-independent-workloads-0.23.json`](live-spire-independent-workloads-0.23.json) — disposable SPIRE 1.16.0 server/client workload, Go cross-layer and CA rollover evidence.
- [live-spire-durable-certificate-revocation-v1.json](live-spire-durable-certificate-revocation-v1.json) — live durable certificate-fingerprint revocation, keep-alive socket teardown and fresh-connection denial using post-rotation SPIRE SVIDs.
- [x509-crl-validation-v1.json](x509-crl-validation-v1.json) — signed CRL validation, TLS handshake enforcement, Workload API snapshot consistency and persistent CRL-number anti-rollback test evidence.
- [shared X.509 CRL state v1](../../x509-crl-shared-state-v1.md) — PostgreSQL-backed multi-host CRL-number state, transaction/ACL boundary and failover threat-model limits.

## Results

- PostgreSQL evaluator: **8/8 stages passed** on PostgreSQL 17.12; 102/102 fresh Supabase-layout tests; 58/58 open 0.21 protocol vectors; 16/16 database-backed red-team attacks blocked.
- Database-backed red team: **16/16 attacks blocked**, zero escapes, all control checks passed.\n- CRL/X.509/host regression suite after the native CRL and PEM fallback milestone: **75 passed, 0 failed**; focused CRL/SPIRE transport suites: **36 passed, 0 failed**.
- Seven conformance profiles, three repetitions: **522/522** measured executions. The `adae.revocation-request.v1` suite contributed **22/22 per run; 66/66 total**, and `adae.revocation-epoch-chain.v1` contributed **16/16 per run; 48/48 total**.
- Independent Go request verifier: **22/22** shared vectors; independent epoch-chain verifier: **16/16**, including cross-language chain-digest parity. Module verification, race tests and vet passed; Go package statement coverage 81.0%; bounded request/epoch parser fuzz campaigns passed.
- Live SPIRE: distinct server/client UIDs 2201/2202, distinct SPIFFE IDs, actual Workload API X.509/JWT-SVID retrieval, mTLS, Go cross-layer request before/after CA rotation, overlap/pruning and old-credential rejection passed.
- Live ADAE certificate revocation: two requests on one real mTLS keep-alive socket passed before revocation; the certificate-bound durable event committed at epoch 1; the active socket was closed; a fresh TLS handshake succeeded but its protected request received 403 connection_revoked before application execution.

## Boundaries and open gates

- The benchmark measures the local Python reference target in Docker Compose, not Go production throughput or end-to-end service latency.
- The live SPIRE 1.16.0 Workload API lab published **zero CRLs**, so native CRL publication by that SPIRE configuration remains unverified. Separate signed-test-CRL tests prove CRL signature/issuer/freshness validation, OpenSSL chain-wide inbound/outbound TLS rejection, and persistent anti-rollback. This does not turn the zero-CRL live SPIRE result into proof that the provider publishes CRLs.
- The pending `20261202001000_revocation_authority_subject_binding.sql` migration was applied only to the disposable evaluator database. It has **not** been applied to hosted Supabase.
- PostgreSQL independently binds tenant authority key ID, JWK thumbprint and issuer subject, and enforces tenant/JTI uniqueness. It does not independently parse delegated chains; the trusted verifier service must verify them before calling the restricted append function.
- No customer trust domain, hosted service, cloud credential or commercial provider tenant was used.
