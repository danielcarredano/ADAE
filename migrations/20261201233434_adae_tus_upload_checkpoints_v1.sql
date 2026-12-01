-- Durable, tenant-scoped TUS upload checkpoints. Upload URLs are encrypted by
-- the application with a separately managed AES-256-GCM checkpoint key.
CREATE TABLE IF NOT EXISTS public.ada_tus_upload_checkpoints (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text NOT NULL CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    bucket_id text NOT NULL CHECK (bucket_id ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'),
    object_key text NOT NULL CHECK (length(object_key) BETWEEN 1 AND 1024),
    payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    payload_bytes bigint NOT NULL CHECK (payload_bytes > 0),
    upload_url_ciphertext bytea,
    upload_url_nonce bytea,
    tus_offset bigint NOT NULL DEFAULT 0 CHECK (tus_offset >= 0),
    state text NOT NULL DEFAULT 'preparing'
        CHECK (state IN ('preparing', 'uploading', 'complete', 'expired', 'failed')),
    session_expires_at timestamptz,
    lease_owner uuid,
    lease_expires_at timestamptz,
    fence bigint NOT NULL DEFAULT 0 CHECK (fence >= 0),
    last_error_code text CHECK (last_error_code IS NULL OR last_error_code ~ '^[A-Za-z][A-Za-z0-9_]{0,63}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    CONSTRAINT ada_tus_upload_checkpoints_key_unique UNIQUE (bucket_id, object_key),
    CONSTRAINT ada_tus_upload_checkpoints_offset_lte_size CHECK (tus_offset <= payload_bytes),
    CONSTRAINT ada_tus_upload_checkpoints_url_pair CHECK (
        (upload_url_ciphertext IS NULL AND upload_url_nonce IS NULL)
        OR (upload_url_ciphertext IS NOT NULL AND upload_url_nonce IS NOT NULL AND octet_length(upload_url_nonce) = 12)
    ),
    CONSTRAINT ada_tus_upload_checkpoints_state_shape CHECK (
        (state = 'complete' AND completed_at IS NOT NULL AND tus_offset = payload_bytes
            AND upload_url_ciphertext IS NULL AND upload_url_nonce IS NULL)
        OR (state <> 'complete' AND completed_at IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS ada_tus_upload_checkpoints_lease_expiry_idx
    ON public.ada_tus_upload_checkpoints (lease_expires_at)
    WHERE state IN ('preparing', 'uploading');
CREATE INDEX IF NOT EXISTS ada_tus_upload_checkpoints_updated_idx
    ON public.ada_tus_upload_checkpoints (updated_at);

ALTER TABLE public.ada_tus_upload_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ada_tus_upload_checkpoints FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.ada_tus_upload_checkpoints FROM PUBLIC;
DO $grant$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.ada_tus_upload_checkpoints FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.ada_tus_upload_checkpoints FROM authenticated;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE public.ada_tus_upload_checkpoints TO service_role;
    END IF;
END
$grant$;
