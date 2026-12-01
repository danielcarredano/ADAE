# ADAE private object archive v1 — Supabase Storage

**Date:** 2026-12-01  
**Project:** `New-project-Adae` (`us-east-1`, PostgreSQL 17.12)  
**Bucket:** `adae-backup-archive`  
**Migration:** `20261201202517_adae_private_backup_storage_bucket_v1`

## Provider decision

Cloudflare R2 was evaluated first, but the connected Cloudflare account returned HTTP 403 / error 10042 for the R2 bucket API: **R2 must be enabled in the Cloudflare Dashboard**. No Cloudflare bucket was created and no Cloudflare resource was changed.

The dedicated ADAE Supabase project was active and had no existing Storage buckets, so this milestone uses its Storage product. The bucket is private, limits individual objects to 100 MiB, and allows only `application/octet-stream` and `application/json`. The bucket has no `anon` or `authenticated` object policies after the live drill; normal client access is denied by default. Trusted server-side access must use a server-only credential or a short-lived user JWT with explicit RLS authorization.

## Implemented

- `src/ada_ledger/object_storage.py` adds a Supabase Storage adapter using the Storage REST API and only standard-library HTTP.
- Backup object keys are content-addressed by tenant, artifact ID and SHA-256 of the ciphertext.
- Writes use `POST` with `x-upsert: false`. Identical retries are idempotent after a read-back hash check; a different payload at an existing key raises a conflict.
- Downloads can be checked against the signed backup manifest's SHA-256 digest.
- The adapter intentionally has no overwrite or delete method and rejects unsafe object-key path segments.
- `scripts/run_supabase_storage_drill.py` performs a live encrypted synthetic-object upload, readback, duplicate retry, conflicting-write attempt, overwrite attempt and digest mismatch check.
- The private bucket provisioning is recorded in the Supabase migration history and mirrored in both repository migration trees. The migration checks for `storage.buckets` and safely no-ops in the local DB-only bootstrap where the Supabase Storage extension is absent.

## Live verification

The live drill ran against the dedicated ADAE Supabase project using a publishable API key and a temporary RLS policy scoped to one random drill prefix. No service-role key was retrieved or passed to the test runner.

- Encrypted synthetic payload: **8,267 bytes**.
- SHA-256: `866121e4a18eabc9b679710508a63523376145a34501e96dcdc981519f9fbbf6`.
- Upload and download completed; read-back bytes and SHA-256 matched.
- Repeating the same create-only upload was idempotent.
- Different bytes at the same object key were rejected as a conflict.
- An explicit upsert attempt was rejected (HTTP 400 carrying the Storage API's 403 RLS denial).
- The object remained unchanged after the rejected upsert.
- A deliberately incorrect expected SHA-256 was rejected by the client adapter.
- A separate delete attempt without a DELETE policy returned an empty response; a subsequent read confirmed the object remained.
- Temporary drill INSERT/SELECT policies were removed. An anonymous read after cleanup returned `NoSuchKey` (HTTP 400), confirming that the private bucket was no longer readable with the publishable key alone.
- No `adae backup drill` policies remain.

Machine evidence: `docs/benchmark-evidence/2026-12-01/supabase-storage-drill-v1.json`.

Two small synthetic drill objects remain in the private bucket as test artifacts (one 4,118-byte marker and the 8,267-byte encrypted object). They contain no customer data and are not publicly readable. They are intentionally disclosed here rather than claiming the test bucket is empty.

## Test coverage

`tests/test_object_storage.py`: **17 passed**. The complete ADAE suite on a fresh PostgreSQL 17.12 database: **384 passed**, zero failures and zero skips, in 60.58 seconds. Repository-wide Ruff, `compileall` across `src`, `tests` and `scripts`, and `git diff --check` also passed. The clean DB-only Supabase bootstrap passed as well: 32 tables, 32 RLS policies and 37 functions, with the Storage-extension migration correctly skipped. Covers content-addressed key derivation, tenant isolation, path traversal rejection, create-only headers, duplicate idempotency, conflict detection, SHA-256 verification, missing objects, authorization errors and transport-error redaction.

The live drill is opt-in and requires temporary path-scoped INSERT/SELECT RLS policies. It is not run in generic CI because CI must not hold credentials to the user's hosted Supabase project. Unit tests run as part of the normal test suite.

To repeat the live drill, generate a random token and temporarily create INSERT and SELECT policies whose `name LIKE` predicate is restricted to `drill/<token>/%`. Set `ADAE_SUPABASE_URL`, `ADAE_SUPABASE_API_KEY` (a publishable key), and `ADAE_SUPABASE_BUCKET`; omit `ADAE_SUPABASE_STORAGE_TOKEN` so the request runs as `anon` under those policies. Run:

```bash
python scripts/run_supabase_storage_drill.py --prefix drill/<token> \
  --json-out build/recovery/supabase-storage-drill.json
```

Drop both temporary policies immediately after the drill. Production server-side use may set `ADAE_SUPABASE_STORAGE_TOKEN` to a server-only credential; never expose that value to browser clients.

## Critical limitations

Supabase Storage **does not support S3 object versioning or native object lock/WORM**; deleted objects are permanently removed. The content-addressed key and `x-upsert: false` behavior are application-level protections, not provider-enforced immutability. A service-role credential bypasses RLS and can still delete objects, so it must remain server-side, be narrowly controlled, and be audited. The 100 MiB bucket cap also requires a future multipart/resumable-upload path for larger backup artifacts.

This milestone proves the storage adapter and private-bucket access behavior. It does not prove immutable retention, off-provider replication, production key custody, disaster-recovery durability, or production RPO/RTO. Cloudflare R2 remains the next provider to evaluate for provider-level retention controls once R2 is enabled on the connected account and its exact lock/retention semantics are validated.
