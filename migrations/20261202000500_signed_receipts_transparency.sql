-- ADAE hardening v1 / item 5 (H5): independent provenance.
--
-- * Every accepted action carries an EdDSA-signed receipt (adae-receipt+jws).
-- * Its RFC 6962 leaf is appended to the tenant Merkle log by the acceptance
--   RPC in the SAME transaction; PostgreSQL recomputes the leaf hash from the
--   stored leaf bytes (it no longer trusts caller-computed hashes).
-- * Witness-cosigned C2SP checkpoints are stored append-only. Cosignatures are
--   produced by separate adae-witness processes with their own keys and are
--   verified (quorum, distinct keys, not the log key) before storage and again
--   by the offline adae-verify CLI.
CREATE TABLE IF NOT EXISTS public.ada_merkle_leaf_texts (
  tenant_id uuid NOT NULL,
  leaf_index bigint NOT NULL,
  leaf_kind text NOT NULL CHECK (leaf_kind ~ '^[a-z][a-z0-9-]{1,63}$'),
  leaf_text text NOT NULL CHECK (length(leaf_text) BETWEEN 2 AND 16384),
  PRIMARY KEY (tenant_id, leaf_index),
  FOREIGN KEY (tenant_id, leaf_index) REFERENCES public.ada_merkle_leaves(tenant_id, leaf_index)
);
CREATE TABLE IF NOT EXISTS public.ada_signed_receipts (
  tenant_id uuid NOT NULL,
  action_jti text NOT NULL,
  receipt_jws text NOT NULL CHECK (length(receipt_jws) BETWEEN 64 AND 65536),
  receipt_digest text NOT NULL CHECK (receipt_digest ~ '^[0-9a-f]{64}$'),
  signer_kid text NOT NULL CHECK (length(signer_kid) BETWEEN 1 AND 512),
  signer_thumbprint text NOT NULL CHECK (signer_thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
  leaf_index bigint NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, action_jti),
  UNIQUE (tenant_id, receipt_digest),
  UNIQUE (tenant_id, leaf_index),
  FOREIGN KEY (tenant_id, action_jti) REFERENCES public.ada_accepted_actions(tenant_id, action_jti),
  FOREIGN KEY (tenant_id, leaf_index) REFERENCES public.ada_merkle_leaf_texts(tenant_id, leaf_index)
);
CREATE TABLE IF NOT EXISTS public.ada_log_checkpoints (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  tree_size bigint NOT NULL CHECK (tree_size > 0),
  root_hash text NOT NULL CHECK (root_hash ~ '^[0-9a-f]{64}$'),
  origin text NOT NULL CHECK (length(origin) BETWEEN 1 AND 512),
  note text NOT NULL CHECK (length(note) BETWEEN 32 AND 65536),
  witnesses text[] NOT NULL CHECK (cardinality(witnesses) >= 1),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, tree_size)
);

DO $migration$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ada_merkle_leaf_texts','ada_signed_receipts','ada_log_checkpoints'] LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS %I ON public.%I', t || '_append_only', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON public.%I FOR EACH ROW EXECUTE FUNCTION public.ada_reject_immutable_ledger_mutation()', t || '_append_only', t);
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_tenant_read', t);
    EXECUTE format('CREATE POLICY %I ON public.%I FOR SELECT TO authenticated USING (EXISTS (SELECT 1 FROM public.ada_tenant_memberships m WHERE m.tenant_id=%I.tenant_id AND m.user_id=(SELECT auth.uid())))', t || '_tenant_read', t, t);
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC, anon, authenticated, service_role', t);
    EXECUTE format('GRANT SELECT ON TABLE public.%I TO authenticated, service_role', t);
  END LOOP;
END
$migration$;

-- Checkpoint storage must only move forward.
CREATE OR REPLACE FUNCTION public.ada_guard_log_checkpoint_v1()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE leaf_count bigint;
BEGIN
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.tenant_id::text || ':ada-merkle-tree', 0));
  SELECT count(*) INTO leaf_count FROM public.ada_merkle_leaves WHERE tenant_id=NEW.tenant_id;
  IF NEW.tree_size > leaf_count THEN
    RAISE EXCEPTION 'adae:checkpoint_ahead_of_log checkpoint names more leaves than the log holds' USING ERRCODE='23514';
  END IF;
  IF EXISTS (SELECT 1 FROM public.ada_log_checkpoints c WHERE c.tenant_id=NEW.tenant_id AND c.tree_size>=NEW.tree_size) THEN
    RAISE EXCEPTION 'adae:checkpoint_not_monotonic checkpoint does not extend the latest stored checkpoint' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS ada_log_checkpoints_monotonic ON public.ada_log_checkpoints;
CREATE TRIGGER ada_log_checkpoints_monotonic BEFORE INSERT ON public.ada_log_checkpoints
  FOR EACH ROW EXECUTE FUNCTION public.ada_guard_log_checkpoint_v1();

-- Internal: append one leaf whose hash PostgreSQL computes from the exact bytes.
CREATE OR REPLACE FUNCTION public.ada_append_log_leaf_v1(
  p_tenant_id uuid, p_kind text, p_record_digest text, p_leaf_text text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  next_index bigint;
  v_hash text := pg_catalog.encode(pg_catalog.sha256('\x00'::bytea || pg_catalog.convert_to(p_leaf_text,'UTF8')),'hex');
BEGIN
  IF coalesce(p_record_digest,'') !~ '^[0-9a-f]{64}$' OR coalesce(p_kind,'') !~ '^[a-z][a-z0-9-]{1,63}$' THEN
    RAISE EXCEPTION 'adae:malformed_leaf invalid log leaf' USING ERRCODE='22023';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_tenant_id::text || ':ada-merkle-tree', 0));
  SELECT coalesce(max(leaf_index)+1,0) INTO next_index FROM public.ada_merkle_leaves WHERE tenant_id=p_tenant_id;
  INSERT INTO public.ada_merkle_leaves(tenant_id,leaf_index,tree_size,leaf_hash,record_kind,record_digest,created_at)
  VALUES (p_tenant_id,next_index,next_index+1,v_hash,p_kind,p_record_digest,pg_catalog.clock_timestamp());
  INSERT INTO public.ada_merkle_leaf_texts(tenant_id,leaf_index,leaf_kind,leaf_text)
  VALUES (p_tenant_id,next_index,p_kind,p_leaf_text);
  RETURN pg_catalog.jsonb_build_object('leaf_index',next_index,'tree_size',next_index+1,'leaf_hash',v_hash);
END $$;
REVOKE ALL ON FUNCTION public.ada_append_log_leaf_v1(uuid,text,text,text) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_guard_log_checkpoint_v1() FROM PUBLIC, anon, authenticated;

-- Witnessed checkpoints are stored through this RPC only.
CREATE OR REPLACE FUNCTION public.ada_store_log_checkpoint_v1(
  p_tenant_id uuid, p_tree_size bigint, p_root_hash text, p_origin text, p_note text, p_witnesses text[]
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  INSERT INTO public.ada_log_checkpoints(tenant_id,tree_size,root_hash,origin,note,witnesses)
  VALUES (p_tenant_id,p_tree_size,p_root_hash,p_origin,p_note,p_witnesses);
END $$;
REVOKE ALL ON FUNCTION public.ada_store_log_checkpoint_v1(uuid,bigint,text,text,text,text[]) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ada_store_log_checkpoint_v1(uuid,bigint,text,text,text,text[]) TO service_role;
