-- Shared, transaction-serialized X.509 CRL anti-rollback state.
--
-- Application instances call only the SECURITY DEFINER functions below.
-- The underlying state is deliberately outside the PostgREST-exposed public
-- schema and is not directly granted to anon/authenticated/service roles.
CREATE SCHEMA IF NOT EXISTS adae_private;
REVOKE ALL ON SCHEMA adae_private FROM PUBLIC;

CREATE TABLE IF NOT EXISTS adae_private.x509_crl_high_water (
  issuer_identity_digest text PRIMARY KEY
    CHECK (issuer_identity_digest ~ '^[0-9a-f]{64}$'),
  crl_number numeric(48,0) NOT NULL
    CHECK (
      crl_number >= 0
      AND crl_number < 730750818665451459101842416358141509827966271488
    ),
  crl_fingerprint text NOT NULL
    CHECK (crl_fingerprint ~ '^[0-9a-f]{64}$'),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
COMMENT ON COLUMN adae_private.x509_crl_high_water.issuer_identity_digest IS
  'SHA-256 domain-separated digest of issuer subject DER and Subject Key Identifier; stable across same-key CA certificate reissuance';

REVOKE ALL ON TABLE adae_private.x509_crl_high_water FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.adae_x509_crl_state_load_v1()
RETURNS TABLE (
  issuer_identity_digest text,
  crl_number numeric,
  crl_fingerprint text
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'adae_private', 'pg_temp'
AS $function$
  SELECT state.issuer_identity_digest, state.crl_number, state.crl_fingerprint
  FROM adae_private.x509_crl_high_water AS state
  ORDER BY state.issuer_identity_digest
$function$;

CREATE OR REPLACE FUNCTION public.adae_x509_crl_state_update_v1(p_updates jsonb)
RETURNS TABLE (
  issuer_identity_digest text,
  crl_number numeric,
  crl_fingerprint text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'adae_private', 'pg_temp'
AS $function$
DECLARE
  candidate record;
  prior_number numeric(48,0);
  prior_fingerprint text;
BEGIN
  IF jsonb_typeof(p_updates) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'invalid_x509_crl_state_update'
      USING ERRCODE = '22023';
  END IF;

  IF jsonb_array_length(p_updates) > 128 THEN
    RAISE EXCEPTION 'oversized_x509_crl_state_update'
      USING ERRCODE = '22023';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM jsonb_array_elements(p_updates) AS item(value)
    WHERE jsonb_typeof(value) IS DISTINCT FROM 'object'
  ) THEN
    RAISE EXCEPTION 'invalid_x509_crl_state_record'
      USING ERRCODE = '22023';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM jsonb_array_elements(p_updates) AS item(value)
    WHERE (SELECT count(*) FROM jsonb_object_keys(value)) <> 3
       OR jsonb_typeof(value->'issuer_identity_digest') IS DISTINCT FROM 'string'
       OR jsonb_typeof(value->'crl_number') IS DISTINCT FROM 'number'
       OR jsonb_typeof(value->'crl_fingerprint') IS DISTINCT FROM 'string'
  ) THEN
    RAISE EXCEPTION 'invalid_x509_crl_state_record'
      USING ERRCODE = '22023';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM jsonb_array_elements(p_updates) AS item(value)
    WHERE (value->>'issuer_identity_digest') !~ '^[0-9a-f]{64}$'
       OR (value->>'crl_number') !~ '^(0|[1-9][0-9]*)$'
       OR (value->>'crl_fingerprint') !~ '^[0-9a-f]{64}$'
  ) THEN
    RAISE EXCEPTION 'invalid_x509_crl_state_record'
      USING ERRCODE = '22023';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM jsonb_array_elements(p_updates) AS item(value)
    WHERE (value->>'crl_number')::numeric >=
          730750818665451459101842416358141509827966271488
  ) THEN
    RAISE EXCEPTION 'x509_crl_number_out_of_range'
      USING ERRCODE = '22023';
  END IF;

  IF EXISTS (
    SELECT value->>'issuer_identity_digest'
    FROM jsonb_array_elements(p_updates) AS item(value)
    GROUP BY value->>'issuer_identity_digest'
    HAVING count(*) > 1
  ) THEN
    RAISE EXCEPTION 'duplicate_x509_crl_state_issuer'
      USING ERRCODE = '22023';
  END IF;

  -- Deterministic issuer ordering avoids deadlocks for multi-issuer snapshots.
  FOR candidate IN
    SELECT value->>'issuer_identity_digest' AS issuer_identity_digest,
           (value->>'crl_number')::numeric(48,0) AS crl_number,
           value->>'crl_fingerprint' AS crl_fingerprint
    FROM jsonb_array_elements(p_updates) AS item(value)
    ORDER BY value->>'issuer_identity_digest'
  LOOP
    INSERT INTO adae_private.x509_crl_high_water (
      issuer_identity_digest, crl_number, crl_fingerprint
    )
    VALUES (
      candidate.issuer_identity_digest,
      candidate.crl_number,
      candidate.crl_fingerprint
    )
    ON CONFLICT ON CONSTRAINT x509_crl_high_water_pkey DO NOTHING;

    SELECT state.crl_number, state.crl_fingerprint
      INTO prior_number, prior_fingerprint
    FROM adae_private.x509_crl_high_water AS state
    WHERE state.issuer_identity_digest = candidate.issuer_identity_digest
    FOR UPDATE;

    IF candidate.crl_number < prior_number THEN
      RAISE EXCEPTION 'x509_crl_number_rollback'
        USING ERRCODE = '23514';
    END IF;

    IF candidate.crl_number = prior_number
       AND candidate.crl_fingerprint <> prior_fingerprint THEN
      RAISE EXCEPTION 'x509_crl_number_equivocation'
        USING ERRCODE = '23514';
    END IF;

    IF candidate.crl_number > prior_number THEN
      UPDATE adae_private.x509_crl_high_water AS state
      SET crl_number = candidate.crl_number,
          crl_fingerprint = candidate.crl_fingerprint,
          updated_at = clock_timestamp()
      WHERE state.issuer_identity_digest = candidate.issuer_identity_digest;
    END IF;
  END LOOP;

  RETURN QUERY
    SELECT state.issuer_identity_digest, state.crl_number, state.crl_fingerprint
    FROM adae_private.x509_crl_high_water AS state
    ORDER BY state.issuer_identity_digest;
END
$function$;

REVOKE ALL ON FUNCTION public.adae_x509_crl_state_load_v1() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.adae_x509_crl_state_update_v1(jsonb) FROM PUBLIC;

-- Supabase service_role can use the guarded RPC boundary. Other runtime roles
-- must be granted EXECUTE explicitly by the database administrator.
DO $grant$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'service_role') THEN
    EXECUTE 'GRANT EXECUTE ON FUNCTION public.adae_x509_crl_state_load_v1() TO service_role';
    EXECUTE 'GRANT EXECUTE ON FUNCTION public.adae_x509_crl_state_update_v1(jsonb) TO service_role';
  END IF;
END
$grant$;
