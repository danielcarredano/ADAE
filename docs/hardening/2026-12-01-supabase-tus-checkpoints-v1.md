# ADAE durable Supabase TUS checkpoints v1

**Date:** 2026-12-01  
**Project:** ADAE standalone  
**Storage:** private Supabase Storage bucket `adae-backup-archive`  
**Database:** ADAE PostgreSQL, with the new checkpoint migration applied to the dedicated Supabase project

## What changed

Large Storage uploads are no longer allowed to use process-local resumable state. Uploads larger than 6 MiB now require both a Supabase bearer JWT and a durable PostgreSQL checkpoint store. The adapter fails closed before creating a TUS session if either dependency is absent.

The new `public.ada_tus_upload_checkpoints` table stores one row per immutable bucket/object key. It binds tenant ID, bucket, object key, expected SHA-256, expected byte count, current remote TUS offset, provider session expiry, state, lease owner, lease expiry, monotonic fencing generation, and timestamps.

The TUS upload URL is a bearer capability. The application encrypts it with AES-256-GCM before it reaches PostgreSQL. A fresh 96-bit nonce is used for every saved URL; authenticated additional data binds the ciphertext to the tenant, bucket, object key, SHA-256 and expected byte count. Database readers cannot move a URL ciphertext to another tenant/object or alter its binding without authentication failure. The URL is cleared from the row after successful object completion.

## Crash/restart behavior

1. A worker inserts or locks the checkpoint row and claims a short-lived lease. Every lease claim increments a monotonically increasing fencing number.
2. If no session exists, the worker creates a TUS session, validates that its URL uses the configured HTTPS Storage origin, encrypts the URL, and commits it together with the conservative expiry timestamp.
3. Before sending data, the worker renews its lease and issues TUS HEAD. The remote Upload-Offset is authoritative: this reconciles a chunk that Supabase committed when the previous process died before it could persist the response.
4. After each successful 6 MiB PATCH, the worker commits the returned offset and renews the lease.
5. If a response is lost, the worker re-reads the remote offset via HEAD and resumes from that position; it does not replay a chunk blindly.
6. A replacement worker may take over only after the previous lease expires. Its larger fencing number makes every state write from the old worker fail. TUS' own upload offset provides the second concurrency guard.
7. If the TUS session has expired, the worker checks whether the final object already exists and verifies its SHA-256/size. If it does not, it resets the checkpoint and creates a new session.
8. Once the final object is readable and its digest/size match, the checkpoint is marked complete and the encrypted URL and nonce are erased.

## Access control and hosted migration

The migration is version **20261201233434** (`adae_tus_upload_checkpoints_v1`). It is mirrored byte-for-byte in `migrations/` and `supabase/migrations/`.

On the dedicated hosted project, verification returned:

- RLS enabled and forced on `ada_tus_upload_checkpoints`.
- Zero client-facing RLS policies on that table.
- `anon` and `authenticated` have no table privileges.
- `service_role` has BYPASSRLS and SELECT, INSERT and UPDATE, but no DELETE privilege on the checkpoint table. The table has zero rows after migration.
- Zero checkpoint rows were created by the migration.
- No TUS upload or PITR archive object was created by this milestone.

This table is deliberately not exposed through the Supabase Data API. The server's PostgreSQL connection must use a trusted backend role that can bypass the table's forced RLS (for Supabase, the privileged server-side service role / database connection). Do not put a service-role credential or the checkpoint encryption key in a browser client.

## Configuration

The large-upload path expects the following in the trusted server runtime:

- `ADAE_SUPABASE_URL`
- `ADAE_SUPABASE_API_KEY`
- `ADAE_SUPABASE_STORAGE_TOKEN` — a valid Supabase JWT used as the TUS bearer credential
- `ADAE_TUS_CHECKPOINT_DATABASE_URL` (or the existing `ADAE_DATABASE_URL`) — PostgreSQL URI with `sslmode=require`, `verify-ca`, or `verify-full`
- `ADAE_TUS_CHECKPOINT_KEY` — standard-base64-encoded, exactly 32 bytes of independent AES-256-GCM key material

The checkpoint encryption key is distinct from the PITR artifact encryption key. It must remain available for as long as any non-complete session URL is stored. Losing or changing it makes existing session URLs undecryptable. A key identifier/key-ring and automatic re-encryption flow are not implemented yet; key rotation must therefore be a controlled operation after all active sessions have completed or expired. Keep the key in a server-side secret store and never commit it.

The configured lease defaults to five minutes and is renewed around network activity. Supabase TUS URLs are valid for up to 24 hours; this implementation records a conservative 23-hour-45-minute expiry.

## Security and operational boundaries

- The upload URL is encrypted at rest in the checkpoint table; it is never written into evidence JSON or application logs.
- Lease state is tenant/object-bound and checked with both owner UUID and fence generation.
- TUS requests use a dedicated no-redirect HTTP opener and validate HTTPS origin before sending the bearer JWT and API key. A redirect cannot forward these credentials to another origin.
- A crash after the provider creates a TUS session but before the worker persists the returned URL can leave an unreferenced TUS session. That URL is not available to a later worker; Supabase expires it within 24 hours. The checkpoint remains in `preparing` and a retry starts a new session.
- No checkpoint garbage-collection job, encryption-key rotation/keyring, provider-independent replication, object lock/WORM, legal hold, or production RPO/RTO is established.
- Supabase Storage still does not provide native object lock/WORM or S3 object versioning. The content-addressed key, create-only write and application checkpoint controls do not make the provider immutable.
- No hosted TUS data upload, hosted backup download, or hosted PostgreSQL restore was performed. A previous hosted archive command was blocked before execution; no PITR artifact is claimed to exist in the bucket.

## Verification

- Focused archive/storage/checkpoint/PITR tests: **50 passed**.
- Complete ADAE suite against a fresh disposable PostgreSQL 17.12 database: **404 passed**, zero failures or skips (49.60 seconds).
- Repository-wide Ruff, compileall across `src`, `tests`, and `scripts`, and `git diff --check`: passed.
- Two real PostgreSQL checkpoint-store integration tests cover independent store instances, lease exclusion/takeover, increasing fence numbers, AES-GCM URL storage/decryption, wrong-key rejection, stale-owner rejection and completion.
- Fresh PostgreSQL 17.12 clean bootstrap: **33 tables, 32 RLS policies and 37 functions**, passed. All 33 ADAE tables have RLS enabled; the single policy-less table is the intentionally server-only TUS checkpoint table.
- The hosted migration applied successfully; hosted grants/RLS were verified independently.

## Invocation

For an authorized server runtime, configure the environment above and run the existing opt-in drill:

```bash
python scripts/run_postgres_pitr_drill.py \
  --archive-supabase \
  --tenant-id <tenant-id> \
  --backup-id <unique-backup-id> \
  --json-out build/recovery/supabase-pitr-archive-drill.json
```

The result is only a hosted archive/restore proof when the same run reports an archived catalog, a verified download, and successful PostgreSQL recovery from the downloaded bundle. Local unit tests and this checkpoint migration alone are not evidence of a hosted restore.
