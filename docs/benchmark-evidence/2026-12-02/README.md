# ADAE 0.23 local evidence pack — 2026-12-02

**Implementation source commit:** `783bd60bc31b4c1cdbee02906d527175e343e5a9aa1485ccfc0531639cb48a05`

This pack records repeatable local engineering checks for the scoped revocation-request milestone. It is not a third-party security certification, IETF endorsement, customer deployment or production performance report.

## Contents

- [`scoped-revocation-request-0.23.json`](scoped-revocation-request-0.23.json) — commit-bound Go/Python request-profile evidence, 22 shared vectors, CLI accept/reject smoke, Go race/vet/fuzz, PostgreSQL evaluator, benchmark and SPIRE summary.
- [`security-engineer-evaluation-0.23.json`](security-engineer-evaluation-0.23.json) — full isolated PostgreSQL 17.12 evaluator report and hashed artifact inventory.
- [`security-engineer-benchmark-0.23.json`](security-engineer-benchmark-0.23.json) — seven open conformance profiles, each repeated three times.
- [`security-engineer-redteam-0.23.json`](security-engineer-redteam-0.23.json) — database-backed attack report.
- [`live-spire-independent-workloads-0.23.json`](live-spire-independent-workloads-0.23.json) — disposable SPIRE 1.16.0 server/client workload, Go cross-layer and CA rollover evidence.

## Results

- PostgreSQL evaluator: **8/8 stages passed**; **529 passed, 13 skipped, 2 warnings**; 97/97 fresh-schema tests; 58/58 open 0.21 protocol vectors.
- Database-backed red team: **16/16 attacks blocked**, zero escapes, all control checks passed.
- Six conformance profiles, three repetitions: **522/522** measured executions. The new `adae.revocation-request.v1` suite contributed **22/22 per run; 66/66 total**.
- Independent Go request verifier: **22/22** shared vectors; module verification, race tests and vet passed; Go package statement coverage 80.8%; bounded request-parser fuzz campaign passed.
- Live SPIRE: distinct server/client UIDs 2201/2202, distinct SPIFFE IDs, actual Workload API X.509/JWT-SVID retrieval, mTLS, Go cross-layer request before/after CA rotation, overlap/pruning and old-credential rejection passed.

## Boundaries and open gates

- The benchmark measures the local Python reference target in Docker Compose, not Go production throughput or end-to-end service latency.
- The SPIRE lab was disposable (`example.org`). It published **zero CRLs**; CRL-based leaf revocation remains untested.
- The pending `20261202001000_revocation_authority_subject_binding.sql` migration was applied only to the disposable evaluator database. It has **not** been applied to hosted Supabase.
- PostgreSQL independently binds tenant authority key ID, JWK thumbprint and issuer subject, and enforces tenant/JTI uniqueness. It does not independently parse delegated chains; the trusted verifier service must verify them before calling the restricted append function.
- No customer trust domain, hosted service, cloud credential or commercial provider tenant was used.
