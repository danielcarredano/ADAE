# PostgreSQL integration security regression

**Run date:** 2026-12-06  
**Database:** PostgreSQL 17.12, disposable and loopback-only  
**Schema:** ADAE 0.21 baseline plus every committed SQL migration, applied in lexical order  
**Purpose:** execute the database-backed security checks that are skipped when the normal unit-test suite has no PostgreSQL DSN.

## Results

| Test group | Result | Execution boundary |
|---|---:|---|
| Full repository test suite with PostgreSQL integration enabled | **718 passed, 0 skipped** | Fresh migrated 0.21 schema; `tests/test_postgres_concurrency.py` run separately |
| PostgreSQL concurrency/revocation module | **26 passed** | Separate fresh PostgreSQL database; module applies its isolated ledger fixture and migrations |
| 16-worker shared delegation-budget stress | **1 passed** | Included in the 718-test full-suite run; 16 simultaneous workers contend for one shared parent budget |
| ADAE 0.21 catalog security checks | **4 passed** | Fully migrated schema; RLS, table grants, RPC grants, and definer search paths |
| Repository lint and compilation | **Passed** | Ruff plus Python `compileall` |
| Delegation schema consistency | **Passed** | 3 valid and 16 invalid envelopes; zero reference-code/schema disagreements |

The full 718-test run included the PostgreSQL-backed dual-layer binding and request path, open conformance and red-team harness, provenance and signed receipts, transparency proofs, cross-organization liability, revocation authority, TUS checkpoints, and persistent X.509 CRL state. The CRL integration tests covered monotonic high-water state, rollback and equivocation rejection, atomic multi-issuer updates, restart persistence, database role boundaries, and concurrent writers.

The separate 26-test concurrency module exercises the shared-ledger race and revocation cases against its own fresh schema. It is run separately because its fixture intentionally bootstraps a focused ledger schema rather than the complete 0.21 production layout.

## Regression found and corrected

Running the previously skipped 16-worker budget stress case against the full 0.21 schema exposed a test-fixture mismatch. The helper supplied placeholder bundle and verification digest strings, while the production schema correctly requires evidence digests in `sha256:<64 lowercase hexadecimal characters>` form. PostgreSQL rejected the fixture at the verification-results constraint before the concurrency budget logic was reached.

The fixture now derives distinct SHA-256 bundle and result digests from each request nonce. The corrected 16-worker test passes: exactly one request is accepted, the remaining requests are rejected by the signed parent call ceiling, and the persisted call/action/nonce counts remain one. This was a test-data correction; no production authorization behavior or database constraint was weakened.

## Reproduction outline

Use a disposable PostgreSQL 17.12 server bound to loopback. Keep the server's administrative DSN in `ADA_TEST_BASE_DATABASE_URL`, create a fresh fully migrated test database with `tests/supabase_layout.py`, and set the resulting database DSN in `ADA_TEST_DATABASE_URL`, `ADAE_CRL_TEST_DATABASE_URL`, and `ADA_TEST_SCHEMA_DSN`.

```bash
export PYTHONPATH="tests:src"
export ADA_TEST_BASE_DATABASE_URL="$DISPOSABLE_POSTGRES_ADMIN_DSN"
export ADA_TEST_DATABASE_URL="$(python - <<'PY'
from supabase_layout import create_layout_database
import os
print(create_layout_database(os.environ["ADA_TEST_BASE_DATABASE_URL"], prefix="adae_security_review"))
PY
)"
export ADAE_CRL_TEST_DATABASE_URL="$ADA_TEST_DATABASE_URL"
export ADA_TEST_SCHEMA_DSN="$ADA_TEST_DATABASE_URL"

python -m pytest -q -rs --ignore=tests/test_postgres_concurrency.py
```

For the isolated concurrency module, point `ADA_TEST_DATABASE_URL` at a second fresh empty database on the same disposable PostgreSQL server and run:

```bash
python -m pytest -q -rs tests/test_postgres_concurrency.py
```

Drop both disposable databases and stop the PostgreSQL server when finished. Never point these test variables at customer, staging, or production databases.

## Security boundary

These results establish that the committed test suite passes against the tested PostgreSQL version and schema in this isolated environment. They are not an independent penetration test, protocol certification, or proof of live network-layer behavior. No live SPIRE deployment, production SVID issuer, production CA/CRL rotation, cloud-provider identity account, customer database, production credential, or external executor was used in this run. Live SPIRE workload identity, mTLS rotation, external provider adapters, and production incident/recovery exercises remain separate release gates.
