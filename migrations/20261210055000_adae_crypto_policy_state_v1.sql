BEGIN;

-- Durable post-quantum crypto-policy trust state. Private signing keys are
-- never stored here; only independently provisioned ML-DSA public keys.
CREATE TABLE IF NOT EXISTS public.ada_crypto_policy_trust_keys (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  key_id text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
  issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
  algorithm text NOT NULL CHECK (algorithm IN ('ML-DSA-44','ML-DSA-65','ML-DSA-87')),
  public_key_bytes bytea NOT NULL,
  not_before timestamptz,
  not_after timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id,key_id),
  CHECK (
    (algorithm='ML-DSA-44' AND octet_length(public_key_bytes)=1312)
    OR (algorithm='ML-DSA-65' AND octet_length(public_key_bytes)=1952)
    OR (algorithm='ML-DSA-87' AND octet_length(public_key_bytes)=2592)
  ),
  CHECK (not_before IS NULL OR not_after IS NULL OR not_after > not_before)
);

COMMENT ON TABLE public.ada_crypto_policy_trust_keys IS
  'Tenant-scoped, public-only ML-DSA verification keys for independently authorized ADAE cryptographic policy bundles. Private keys must remain outside ADAE.';
COMMENT ON COLUMN public.ada_crypto_policy_trust_keys.revoked_at IS
  'Terminal trust-key revocation timestamp. A revoked key cannot be reactivated or replaced under the same key_id.';

CREATE TABLE IF NOT EXISTS public.ada_crypto_policy_versions (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  target_spiffe_id text NOT NULL CHECK (
    length(target_spiffe_id) BETWEEN 1 AND 512
    AND target_spiffe_id ~ '^spiffe://[^/?#]+(/[^?#]+)?$'
  ),
  epoch bigint NOT NULL CHECK (epoch BETWEEN 1 AND 9007199254740991),
  policy_id text NOT NULL CHECK (length(policy_id) BETWEEN 1 AND 256),
  policy_digest text NOT NULL CHECK (policy_digest ~ '^sha256:[0-9a-f]{64}$'),
  parent_policy_digest text CHECK (
    parent_policy_digest IS NULL OR parent_policy_digest ~ '^sha256:[0-9a-f]{64}$'
  ),
  issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
  signing_key_id text NOT NULL,
  signing_algorithm text NOT NULL CHECK (signing_algorithm IN ('ML-DSA-44','ML-DSA-65','ML-DSA-87')),
  compact_jws text NOT NULL CHECK (length(compact_jws) BETWEEN 1 AND 1048576),
  issued_at timestamptz NOT NULL,
  not_before timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id,target_spiffe_id,epoch),
  UNIQUE (tenant_id,target_spiffe_id,policy_digest),
  FOREIGN KEY (tenant_id,signing_key_id)
    REFERENCES public.ada_crypto_policy_trust_keys(tenant_id,key_id) ON DELETE RESTRICT,
  CHECK ((epoch=1 AND parent_policy_digest IS NULL) OR (epoch>1 AND parent_policy_digest IS NOT NULL)),
  CHECK (issued_at <= not_before AND expires_at > not_before)
);

COMMENT ON TABLE public.ada_crypto_policy_versions IS
  'Append-only, signed policy history. Epoch and parent-digest continuity is serialized per tenant by a database advisory transaction lock.';
CREATE INDEX IF NOT EXISTS ada_crypto_policy_versions_latest_idx
  ON public.ada_crypto_policy_versions(tenant_id,target_spiffe_id,epoch DESC);

CREATE OR REPLACE FUNCTION public.ada_guard_crypto_policy_trust_key_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    PERFORM pg_advisory_xact_lock(
      hashtextextended(OLD.tenant_id::text || ':ada-crypto-policy',0)
    );
    RAISE EXCEPTION 'crypto policy trust keys cannot be deleted'
      USING ERRCODE='55000';
  ELSE
    PERFORM pg_advisory_xact_lock(
      hashtextextended(NEW.tenant_id::text || ':ada-crypto-policy',0)
    );
  END IF;
  IF TG_OP='INSERT' AND NEW.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'crypto policy trust keys cannot be inserted as revoked'
      USING ERRCODE='55000';
  END IF;
  IF TG_OP='UPDATE' THEN
    IF ROW(NEW.tenant_id,NEW.key_id,NEW.issuer,NEW.algorithm,NEW.public_key_bytes,
           NEW.not_before,NEW.not_after,NEW.created_at)
       IS DISTINCT FROM
       ROW(OLD.tenant_id,OLD.key_id,OLD.issuer,OLD.algorithm,OLD.public_key_bytes,
           OLD.not_before,OLD.not_after,OLD.created_at) THEN
      RAISE EXCEPTION 'crypto policy trust key material is immutable'
        USING ERRCODE='55000';
    END IF;
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL THEN
      RAISE EXCEPTION 'crypto policy trust-key revocation is terminal'
        USING ERRCODE='55000';
    END IF;
    IF NEW.revoked_at > clock_timestamp() THEN
      RAISE EXCEPTION 'crypto policy trust-key revocation cannot be future-dated'
        USING ERRCODE='22023';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS ada_crypto_policy_trust_key_guard ON public.ada_crypto_policy_trust_keys;
CREATE TRIGGER ada_crypto_policy_trust_key_guard
  BEFORE INSERT OR UPDATE OR DELETE ON public.ada_crypto_policy_trust_keys
  FOR EACH ROW EXECUTE FUNCTION public.ada_guard_crypto_policy_trust_key_v1();

CREATE OR REPLACE FUNCTION public.ada_guard_crypto_policy_version_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  previous_epoch bigint;
  previous_digest text;
  key_is_trusted boolean;
BEGIN
  PERFORM pg_advisory_xact_lock(
    hashtextextended(NEW.tenant_id::text || ':ada-crypto-policy',0)
  );

  SELECT epoch,policy_digest
    INTO previous_epoch,previous_digest
    FROM public.ada_crypto_policy_versions
   WHERE tenant_id=NEW.tenant_id AND target_spiffe_id=NEW.target_spiffe_id
   ORDER BY epoch DESC
   LIMIT 1;

  IF NOT FOUND THEN
    IF NEW.epoch <> 1 OR NEW.parent_policy_digest IS NOT NULL THEN
      RAISE EXCEPTION 'crypto policy genesis must start at epoch 1 without a parent'
        USING ERRCODE='22023';
    END IF;
  ELSE
    IF NEW.epoch <> previous_epoch + 1
       OR NEW.parent_policy_digest IS DISTINCT FROM previous_digest THEN
      RAISE EXCEPTION 'crypto policy epoch rollback, gap or parent fork'
        USING ERRCODE='40001';
    END IF;
  END IF;

  SELECT EXISTS (
    SELECT 1
      FROM public.ada_crypto_policy_trust_keys k
     WHERE k.tenant_id=NEW.tenant_id
       AND k.key_id=NEW.signing_key_id
       AND k.issuer=NEW.issuer
       AND k.algorithm=NEW.signing_algorithm
       AND k.revoked_at IS NULL
       AND (k.not_before IS NULL OR k.not_before <= clock_timestamp())
       AND (k.not_after IS NULL OR k.not_after > clock_timestamp())
  ) INTO key_is_trusted;
  IF NOT key_is_trusted THEN
    RAISE EXCEPTION 'crypto policy signing key is unknown, revoked, expired or mismatched'
      USING ERRCODE='22023';
  END IF;

  IF NEW.not_before > clock_timestamp() OR NEW.expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'crypto policy must be currently valid when appended'
      USING ERRCODE='22023';
  END IF;

  RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS ada_crypto_policy_version_guard ON public.ada_crypto_policy_versions;
CREATE TRIGGER ada_crypto_policy_version_guard
  BEFORE INSERT ON public.ada_crypto_policy_versions
  FOR EACH ROW EXECUTE FUNCTION public.ada_guard_crypto_policy_version_v1();

DROP TRIGGER IF EXISTS ada_crypto_policy_versions_append_only ON public.ada_crypto_policy_versions;
CREATE TRIGGER ada_crypto_policy_versions_append_only
  BEFORE UPDATE OR DELETE ON public.ada_crypto_policy_versions
  FOR EACH ROW EXECUTE FUNCTION public.ada_reject_immutable_ledger_mutation();

ALTER TABLE public.ada_crypto_policy_trust_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ada_crypto_policy_trust_keys FORCE ROW LEVEL SECURITY;
ALTER TABLE public.ada_crypto_policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ada_crypto_policy_versions FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.ada_crypto_policy_trust_keys FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_crypto_policy_versions FROM PUBLIC, anon, authenticated, service_role;

-- The backend service role uses narrowly scoped, search-path-pinned RPCs.
-- It receives no direct table privileges, preserving ADAE's default-ACL
-- invariant that runtime roles access protected data through approved RPCs.
CREATE OR REPLACE FUNCTION public.ada_crypto_policy_register_trust_key_v1(
  p_tenant_id uuid,
  p_key_id text,
  p_issuer text,
  p_algorithm text,
  p_public_key_bytes bytea,
  p_not_before timestamptz DEFAULT NULL,
  p_not_after timestamptz DEFAULT NULL
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  existing public.ada_crypto_policy_trust_keys%ROWTYPE;
  inserted_key_id text;
BEGIN
  PERFORM pg_advisory_xact_lock(
    hashtextextended(p_tenant_id::text || ':ada-crypto-policy',0)
  );
  INSERT INTO public.ada_crypto_policy_trust_keys(
    tenant_id,key_id,issuer,algorithm,public_key_bytes,not_before,not_after
  ) VALUES (
    p_tenant_id,p_key_id,p_issuer,p_algorithm,p_public_key_bytes,p_not_before,p_not_after
  )
  ON CONFLICT (tenant_id,key_id) DO NOTHING
  RETURNING key_id INTO inserted_key_id;
  IF FOUND THEN
    RETURN true;
  END IF;

  SELECT * INTO existing
    FROM public.ada_crypto_policy_trust_keys
   WHERE tenant_id=p_tenant_id AND key_id=p_key_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'crypto policy trust key disappeared during registration'
      USING ERRCODE='40001';
  END IF;
  IF existing.issuer IS DISTINCT FROM p_issuer
     OR existing.algorithm IS DISTINCT FROM p_algorithm
     OR existing.public_key_bytes IS DISTINCT FROM p_public_key_bytes
     OR existing.not_before IS DISTINCT FROM p_not_before
     OR existing.not_after IS DISTINCT FROM p_not_after THEN
    RAISE EXCEPTION 'crypto policy key id is already bound to different immutable key material'
      USING ERRCODE='22023';
  END IF;
  IF existing.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'a revoked crypto policy key id cannot be reactivated'
      USING ERRCODE='55000';
  END IF;
  RETURN false;
END
$$;

CREATE OR REPLACE FUNCTION public.ada_crypto_policy_revoke_trust_key_v1(
  p_tenant_id uuid,
  p_key_id text
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  existing_revoked_at timestamptz;
  result_revoked_at timestamptz;
BEGIN
  PERFORM pg_advisory_xact_lock(
    hashtextextended(p_tenant_id::text || ':ada-crypto-policy',0)
  );
  SELECT revoked_at INTO existing_revoked_at
    FROM public.ada_crypto_policy_trust_keys
   WHERE tenant_id=p_tenant_id AND key_id=p_key_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'crypto policy trust key was not found'
      USING ERRCODE='22023';
  END IF;
  IF existing_revoked_at IS NOT NULL THEN
    RETURN existing_revoked_at;
  END IF;
  UPDATE public.ada_crypto_policy_trust_keys
     SET revoked_at=clock_timestamp()
   WHERE tenant_id=p_tenant_id AND key_id=p_key_id AND revoked_at IS NULL
  RETURNING revoked_at INTO result_revoked_at;
  IF result_revoked_at IS NULL THEN
    RAISE EXCEPTION 'crypto policy trust key revocation raced another writer'
      USING ERRCODE='40001';
  END IF;
  RETURN result_revoked_at;
END
$$;

CREATE OR REPLACE FUNCTION public.ada_crypto_policy_list_trust_keys_v1(
  p_tenant_id uuid
)
RETURNS TABLE(
  key_id text,
  algorithm text,
  issuer text,
  public_key_bytes bytea,
  not_before timestamptz,
  not_after timestamptz,
  revoked_at timestamptz
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT k.key_id,k.algorithm,k.issuer,k.public_key_bytes,k.not_before,k.not_after,k.revoked_at
    FROM public.ada_crypto_policy_trust_keys k
   WHERE k.tenant_id=p_tenant_id
   ORDER BY k.key_id
$$;

CREATE OR REPLACE FUNCTION public.ada_crypto_policy_get_latest_v1(
  p_tenant_id uuid,
  p_target_spiffe_id text
)
RETURNS TABLE(
  policy_id text,
  epoch bigint,
  policy_digest text,
  parent_policy_digest text,
  issuer text,
  signing_key_id text,
  signing_algorithm text,
  compact_jws text
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT v.policy_id,v.epoch,v.policy_digest,v.parent_policy_digest,v.issuer,
         v.signing_key_id,v.signing_algorithm,v.compact_jws
    FROM public.ada_crypto_policy_versions v
   WHERE v.tenant_id=p_tenant_id AND v.target_spiffe_id=p_target_spiffe_id
   ORDER BY v.epoch DESC
   LIMIT 1
$$;

CREATE OR REPLACE FUNCTION public.ada_crypto_policy_append_v1(
  p_tenant_id uuid,
  p_target_spiffe_id text,
  p_epoch bigint,
  p_policy_id text,
  p_policy_digest text,
  p_parent_policy_digest text,
  p_issuer text,
  p_signing_key_id text,
  p_signing_algorithm text,
  p_compact_jws text,
  p_issued_at timestamptz,
  p_not_before timestamptz,
  p_expires_at timestamptz
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(
    hashtextextended(p_tenant_id::text || ':ada-crypto-policy',0)
  );
  IF p_not_before > clock_timestamp() OR p_expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'crypto policy must be currently valid when appended'
      USING ERRCODE='22023';
  END IF;
  INSERT INTO public.ada_crypto_policy_versions(
    tenant_id,target_spiffe_id,epoch,policy_id,policy_digest,parent_policy_digest,
    issuer,signing_key_id,signing_algorithm,compact_jws,issued_at,not_before,expires_at
  ) VALUES (
    p_tenant_id,p_target_spiffe_id,p_epoch,p_policy_id,p_policy_digest,p_parent_policy_digest,
    p_issuer,p_signing_key_id,p_signing_algorithm,p_compact_jws,p_issued_at,p_not_before,p_expires_at
  );
END
$$;

REVOKE ALL ON FUNCTION public.ada_crypto_policy_register_trust_key_v1(uuid,text,text,text,bytea,timestamptz,timestamptz) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_crypto_policy_revoke_trust_key_v1(uuid,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_crypto_policy_list_trust_keys_v1(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_crypto_policy_get_latest_v1(uuid,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_crypto_policy_append_v1(uuid,text,bigint,text,text,text,text,text,text,text,timestamptz,timestamptz,timestamptz) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ada_crypto_policy_register_trust_key_v1(uuid,text,text,text,bytea,timestamptz,timestamptz) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_crypto_policy_revoke_trust_key_v1(uuid,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_crypto_policy_list_trust_keys_v1(uuid) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_crypto_policy_get_latest_v1(uuid,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_crypto_policy_append_v1(uuid,text,bigint,text,text,text,text,text,text,text,timestamptz,timestamptz,timestamptz) TO service_role;

REVOKE ALL ON FUNCTION public.ada_guard_crypto_policy_trust_key_v1() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_guard_crypto_policy_version_v1() FROM PUBLIC, anon, authenticated;

COMMIT;
