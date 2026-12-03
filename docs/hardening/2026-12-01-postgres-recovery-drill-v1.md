# ADAE PostgreSQL recovery drill v1

**Date:** 2026-12-01
**Branch:** `milestone/postgres-recovery-drill-v1`
**Scope:** repeatable logical backup and restore verification against disposable PostgreSQL databases.

## What was tested

A fresh PostgreSQL 17.12 container used tmpfs storage. The source database was initialized using ADAE's PostgreSQL integration fixture and populated by the existing integration suite. A separate empty database on the same disposable server was the restore target.

The drill:

1. Requires distinct source and target databases and a password-protected PostgreSQL URI.
2. Writes a mode-0600 temporary `pgpass` file and strips the password from the connection URI passed to PostgreSQL client utilities.
3. Refuses to restore over a target containing application tables.
4. Creates a custom-format `pg_dump` archive, computes SHA-256, and restores with `pg_restore --exit-on-error --no-owner --no-acl`.
5. Compares PostgreSQL major/minor server version, every non-system table's row count, RLS policy count and non-system function count.
6. Writes a JSON report. The archive and temporary password file are removed when the drill exits.

## Recorded run

- PostgreSQL server and matching client: 17.12.
- Source: 25 non-system tables; 15 RLS policies; 61 non-system functions.
- Restore target: independent empty database on the same disposable PostgreSQL instance.
- Archive size: 202,136 bytes.
- Archive SHA-256: `7317c45d0a29a38ab3e2d6d8c589015ab42d0aba96a104b3123f51a2c0b52b5e`.
- Local backup time: 0.293 seconds.
- Local restore time: 0.3157 seconds.
- Inventory comparison: exact match.
- Seed integration suite: 25 passed.
- Full ADAE suite after adding the drill: **354 passed**, zero failures or skips.
- Fresh clean bootstrap: 32 tables, 32 RLS policies and 37 functions; passed.
- Ruff, compileall and `git diff --check`: passed.

Machine-readable evidence: `docs/benchmark-evidence/2026-12-01/postgres-recovery-drill-v1.json`.

## Repeat

Use two separate, disposable databases and matching PostgreSQL client utilities:

```bash
python scripts/postgres_recovery_drill.py \
  --source-url "$ADA_TEST_DATABASE_URL" \
  --target-url "$ADA_RESTORE_TEST_DATABASE_URL" \
  --json-out build/recovery/postgres-restore-drill.json
```

If `pg_dump` / `pg_restore` are not on PATH, set `PG_DUMP_BIN` and `PG_RESTORE_BIN` to matching client executable paths or wrapper commands. Keep the source and target credentials out of shell history and CI logs.

## Explicit limitations

This is a single-node logical backup/restore exercise against a small test database. The backup archive was transient and was not an encrypted, durable, off-site artifact. This does **not** establish point-in-time recovery, WAL archiving, backup retention, immutable storage, key recovery, cross-region restore, standby promotion, failover RTO/RPO, large-database throughput, or production recovery readiness. The measured timings are local lab measurements, not service-level objectives.

Before a production claim, ADAE still needs encrypted durable backup storage, signed backup manifests, retention and deletion controls, WAL/PITR, scheduled restore drills, multi-node and regional failure tests, and independently verified recovery objectives.
