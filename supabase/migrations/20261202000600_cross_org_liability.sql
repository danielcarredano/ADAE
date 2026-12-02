-- ADAE hardening v1 / item 6: cross-organization liability binding.
--
-- A delegation hop whose issuer and delegatee belong to different registered
-- organizations (ada_principal_policies.organization_id) must carry a
-- COSE_Sign responsibility statement signed by BOTH organizations' keys
-- (ada_trust_anchors key_type='organization'), bound to the exact hop digest
-- and to registered, versioned, hashed terms. ada_accept_action_v4 enforces
-- presence and binding; Python verifies the two Ed25519 signatures. Accepted
-- statements are stored append-only and appended to the tenant transparency
-- log, so neither party can later deny them.
CREATE TABLE IF NOT EXISTS public.ada_liability_terms (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  terms_id text NOT NULL CHECK (terms_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
  terms_version text NOT NULL CHECK (terms_version ~ '^[A-Za-z0-9._-]{1,64}$'),
  terms_digest text NOT NULL CHECK (terms_digest ~ '^[0-9a-f]{64}$'),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')),
  document_uri text,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, terms_id, terms_version)
);
CREATE TABLE IF NOT EXISTS public.ada_liability_statements (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  statement_digest text NOT NULL CHECK (statement_digest ~ '^[0-9a-f]{64}$'),
  hop_digest text NOT NULL CHECK (hop_digest ~ '^[0-9a-f]{64}$'),
  hop_index integer NOT NULL CHECK (hop_index BETWEEN 0 AND 63),
  delegator_org text NOT NULL,
  delegatee_org text NOT NULL,
  terms_id text NOT NULL,
  terms_version text NOT NULL,
  terms_digest text NOT NULL CHECK (terms_digest ~ '^[0-9a-f]{64}$'),
  liability_cap_minor numeric(24,0) NOT NULL CHECK (liability_cap_minor >= 0),
  currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
  jurisdiction text NOT NULL CHECK (length(jurisdiction) BETWEEN 1 AND 128),
  effective_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  statement_cose text NOT NULL CHECK (length(statement_cose) BETWEEN 32 AND 65536),
  payload_text text NOT NULL,
  leaf_index bigint NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, statement_digest),
  FOREIGN KEY (tenant_id, terms_id, terms_version) REFERENCES public.ada_liability_terms(tenant_id, terms_id, terms_version),
  FOREIGN KEY (tenant_id, leaf_index) REFERENCES public.ada_merkle_leaf_texts(tenant_id, leaf_index),
  CHECK (delegator_org <> delegatee_org),
  CHECK (expires_at > effective_at)
);
CREATE INDEX IF NOT EXISTS ada_liability_statements_hop_idx ON public.ada_liability_statements(tenant_id, hop_digest);

DO $migration$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ada_liability_terms','ada_liability_statements'] LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_tenant_read', t);
    EXECUTE format('CREATE POLICY %I ON public.%I FOR SELECT TO authenticated USING (EXISTS (SELECT 1 FROM public.ada_tenant_memberships m WHERE m.tenant_id=%I.tenant_id AND m.user_id=(SELECT auth.uid())))', t || '_tenant_read', t, t);
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC, anon, authenticated, service_role', t);
    EXECUTE format('GRANT SELECT ON TABLE public.%I TO authenticated, service_role', t);
  END LOOP;
END
$migration$;
DROP TRIGGER IF EXISTS ada_liability_statements_append_only ON public.ada_liability_statements;
CREATE TRIGGER ada_liability_statements_append_only BEFORE UPDATE OR DELETE ON public.ada_liability_statements
  FOR EACH ROW EXECUTE FUNCTION public.ada_reject_immutable_ledger_mutation();

CREATE OR REPLACE FUNCTION public.ada_principal_organization_v1(p_tenant_id uuid, p_principal text)
RETURNS text LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT p.organization_id FROM public.ada_principal_policies p
   WHERE p.tenant_id=p_tenant_id AND p.principal_id=p_principal
$$;
REVOKE ALL ON FUNCTION public.ada_principal_organization_v1(uuid,text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ada_principal_organization_v1(uuid,text) TO service_role;
