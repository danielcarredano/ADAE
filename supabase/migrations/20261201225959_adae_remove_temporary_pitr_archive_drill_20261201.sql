-- Revoke the exact temporary archive-drill policies before any later migration runs.
DO $$
BEGIN
    IF to_regclass('storage.objects') IS NOT NULL THEN
        EXECUTE 'DROP POLICY IF EXISTS "adae_pitr_arc_20261201_insert" ON storage.objects';
        EXECUTE 'DROP POLICY IF EXISTS "adae_pitr_arc_20261201_select" ON storage.objects';
    END IF;
END
$$;
