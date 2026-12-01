-- ADAE private archive bucket. Intentionally has no anon/authenticated object
-- policies: only trusted server-side credentials may access backup artifacts.
-- Supabase Storage does not currently provide S3 object versioning/object lock;
-- callers must use content-addressed keys and create-only writes.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
    'adae-backup-archive',
    'adae-backup-archive',
    false,
    104857600,
    array['application/octet-stream', 'application/json']::text[]
)
on conflict (id) do update
set public = false,
    file_size_limit = excluded.file_size_limit,
    allowed_mime_types = excluded.allowed_mime_types;
