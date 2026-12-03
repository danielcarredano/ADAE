-- Temporary, tenant-prefix-scoped anon access for the 2026-12-01 archive drill.
-- The immediately following migration revokes both policies. This is not a production policy.
DO $$
BEGIN
    IF to_regclass('storage.objects') IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM pg_policies
            WHERE schemaname = 'storage' AND tablename = 'objects'
              AND policyname = 'adae_pitr_arc_20261201_insert'
        ) THEN
            EXECUTE $policy$
                CREATE POLICY "adae_pitr_arc_20261201_insert"
                ON storage.objects FOR INSERT TO anon
                WITH CHECK (
                    bucket_id = 'adae-backup-archive'
                    AND name LIKE 'v1/drill-pitr-archive-20261201-a1b2/%'
                )
            $policy$;
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_policies
            WHERE schemaname = 'storage' AND tablename = 'objects'
              AND policyname = 'adae_pitr_arc_20261201_select'
        ) THEN
            EXECUTE $policy$
                CREATE POLICY "adae_pitr_arc_20261201_select"
                ON storage.objects FOR SELECT TO anon
                USING (
                    bucket_id = 'adae-backup-archive'
                    AND name LIKE 'v1/drill-pitr-archive-20261201-a1b2/%'
                )
            $policy$;
        END IF;
    END IF;
END
$$;
