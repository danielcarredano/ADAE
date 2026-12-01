-- ADAE private archive bucket. Intentionally has no anon/authenticated object
-- policies: only trusted server-side credentials may access backup artifacts.
-- Supabase Storage does not currently provide S3 object versioning/object lock;
-- callers must use content-addressed keys and create-only writes.
-- Local DB-only bootstrap environments may not install the Storage extension;
-- in that case this provider-specific provisioning migration is a deliberate no-op.
DO $adae_bucket$
BEGIN
    IF to_regclass('storage.buckets') IS NOT NULL THEN
        EXECUTE $bucket_sql$
            INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
            VALUES (
                'adae-backup-archive',
                'adae-backup-archive',
                false,
                104857600,
                ARRAY['application/octet-stream', 'application/json']::text[]
            )
            ON CONFLICT (id) DO UPDATE
            SET public = false,
                file_size_limit = EXCLUDED.file_size_limit,
                allowed_mime_types = EXCLUDED.allowed_mime_types
        $bucket_sql$;
    END IF;
END;
$adae_bucket$;
