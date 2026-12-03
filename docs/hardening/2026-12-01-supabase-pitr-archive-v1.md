# ADAE PITR archive and remote restore v1

**Date:** 2026-12-01  
**Project:** ADAE standalone (`New-project-Adae`)  
**Storage:** private Supabase bucket `adae-backup-archive`  
**Code:** `scripts/postgres_pitr_archive.py`, `scripts/run_postgres_pitr_drill.py`

## What changed

The prior milestone proved that the private Storage adapter can create and read content-addressed objects. This milestone connects that adapter to the actual encrypted PostgreSQL PITR bundle format and adds a full retrieval path.

1. `archive_bundle` calls `verify_bundle` before making any remote write. It uploads the encrypted base backup and required WAL artifacts, `manifest.json`, and `manifest.sig` as separate content-addressed objects.
2. Every object is create-only (`x-upsert: false`), read back, and checked against its SHA-256 and byte count. A bounded retry handles a lost upload response: if the first POST committed remotely but the response was lost, an identical retry resolves the duplicate by reading and hashing the existing object.
3. A catalog binds the tenant, backup ID, manifest digest, signing-key fingerprint, WAL metadata, and every object key/hash/size. The catalog is signed with the bundle's Ed25519 signing key. Its signature is published first; `catalog.json` is published last as the archive commit marker. Reusing a backup ID for different content conflicts instead of overwriting.
4. `download_bundle` verifies the catalog signature and trust-anchor fingerprint, downloads every referenced object with digest/size checks, reconstructs the bundle in a temporary directory, verifies the original signed PITR manifest and inventory, cross-checks the catalog against that manifest, and atomically publishes the local bundle only after all checks pass.
5. `run_postgres_pitr_drill.py --archive-supabase` opts into the hosted path. It creates the physical backup/WAL bundle, uploads it, downloads it again, then performs `restore_bundle` and PostgreSQL recovery from the downloaded copy. The ordinary credential-free local drill remains the default.

## Object layout and failure behavior

Artifact objects use a key of the form:

`v1/<tenant>/<sha-prefix>/<sha256>/<artifact-id>.<suffix>`

The catalog pointer is deterministic:

- `v1/<tenant>/catalog/<backup-id>/catalog.json`
- `v1/<tenant>/catalog/<backup-id>/catalog.sig`

A partial upload can leave private, unreferenced content objects, but it does not publish a catalog pointer. The adapter exposes no delete/overwrite method. Upload retries are bounded to three attempts. Missing objects, corrupted bytes, mismatched catalog inventories, invalid signatures, wrong trust anchors, and oversized objects fail closed. A failed download does not publish a partial restore directory or alter an existing non-empty destination.

## Size boundary

The bucket is configured with a 104,857,600-byte (100 MiB) per-object limit. The archive path enforces the same limit before sending any object. Objects up to 6 MiB use the standard Storage upload endpoint. Larger objects use the Supabase TUS resumable endpoint with the documented 6 MiB chunk size and HEAD-based offset recovery after a lost chunk response; the project-specific direct Storage hostname is used for the TUS session. TUS uploads fail before network access unless `ADAE_SUPABASE_STORAGE_TOKEN` supplies a server-side/session JWT; the publishable API key alone is not sufficient for the bearer authorization required by this path. A single artifact above the bucket limit is rejected before the first remote write. The TUS upload URL is currently held in process memory rather than a durable checkpoint, so a process crash loses the ability to resume that exact session after restart; the incomplete upload is not exposed as a completed object and Supabase expires its resumable URL after up to 24 hours. S3 multipart is not implemented.

## Verification performed

### Local tests and PostgreSQL recovery

- Archive contract tests: signed upload/download round trip; decrypt and restore after download; lost-response retry; corruption detection; missing-object failure; signed-catalog tamper detection; wrong trust anchor; size-limit rejection; no mutation of an existing restore destination; and backup-ID collision handling.
- Storage adapter tests also simulate a committed 6 MiB TUS chunk whose response is lost, verify HEAD-based offset recovery, verify the required bearer JWT and API-key headers, reject a missing JWT before network access, verify the final payload, and reject an upload URL on an untrusted host.
- Focused archive, object-storage, and PITR-bundle tests: **43 passed**.
- Complete ADAE suite: **370 passed, 2 skipped**.
- Repository-wide Ruff: passed.
- `compileall` for `src`, `tests`, and `scripts`: passed.
- Fresh PostgreSQL 17.12 DB-only bootstrap: passed with **32 tables, 32 RLS policies, and 37 functions**. The guarded Storage migrations safely no-op where `storage.objects` is not installed.
- The ordinary disposable PostgreSQL 17.12 PITR drill passed after the runner change: four encrypted artifacts, 54,404,621 total encrypted artifact bytes, three required WAL segments, exact recovery to the requested timestamp, and the post-target event excluded. Measured local restore was 1.8058 seconds. This particular run restored from the local encrypted bundle, not from Supabase.

Machine evidence: `docs/benchmark-evidence/2026-12-01/supabase-pitr-archive-contract-v1.json`.

### Hosted Supabase boundary

The dedicated ADAE Supabase project was confirmed `ACTIVE_HEALTHY`; the archive bucket remains private with a 104,857,600-byte cap and only `application/octet-stream` / `application/json` MIME types. A tenant-prefix-scoped temporary INSERT/SELECT policy pair was added for the intended live drill, then removed immediately. The hosted policy query afterward returned **zero** matching policies, and the two policy migrations are recorded and mirrored in the repository.

The hosted archive command was blocked before execution by the tool safety gate. No PITR objects were uploaded by this milestone, and no hosted download or remote-backed PostgreSQL restore is claimed. The only hosted objects remain the two small synthetic artifacts disclosed in the previous Storage milestone. The hosted test must be rerun from an authorized server environment with the required Storage access token and a tightly scoped policy; do not put a service-role key in the repository or a browser client.

## Security and operational limits

- The original PITR manifest and the archive catalog are Ed25519 signed; encrypted artifacts use AES-256-GCM chunked encryption. The trusted public key and AES key must still be distributed and retained securely outside this bundle. This does not create durable key custody or KMS-backed recovery.
- Supabase Storage does **not** provide S3 object versioning or native object lock/WORM. Content-addressed names and create-only requests are application-level protections, not provider-enforced immutability. Privileged server credentials can still delete objects.
- No independent-region replication, retention/legal hold, second-provider copy, automated garbage collection for orphaned uploads, or production RPO/RTO has been proven.
- No customer data was used in the local drill. No new hosted PITR object was uploaded.

## Invocation

Set `ADAE_SUPABASE_URL`, `ADAE_SUPABASE_API_KEY`, `ADAE_SUPABASE_BUCKET`, and `ADAE_SUPABASE_STORAGE_TOKEN` in the trusted runtime environment. The bearer token must be a valid Supabase JWT with Storage access. Prefer a user/session JWT with policies scoped to the intended tenant prefix: user-scoped JWT operations are subject to Storage RLS. A `service_role` JWT bypasses RLS and can delete objects, so it has a much broader blast radius and must remain server-side, never in a frontend or source file. Do not grant a broad service-role token to an untrusted caller. Then run:

```bash
python scripts/run_postgres_pitr_drill.py \\
  --archive-supabase \\
  --tenant-id <tenant-id> \\
  --backup-id <unique-backup-id> \\
  --json-out build/recovery/supabase-pitr-archive-drill.json
```

Do not interpret the local-only result as evidence of a hosted restore. A hosted success requires `supabase_archive.result = archived`, `supabase_download_verification.result = downloaded_and_verified`, and the final recovered PostgreSQL state from this same run.
