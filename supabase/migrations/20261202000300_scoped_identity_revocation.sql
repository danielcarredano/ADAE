-- ADAE hardening v1 / H3 + M6: typed identity revocation with scoped authority.
--
-- Revocation events keep their existing shape (a revoked digest per epoch);
-- the digest is typed by construction (see ada_ledger.revocation_subjects):
-- delegations, keys (RFC 7638 thumbprint hex), principals/workloads/executors
-- (sha256 of {"adae_subject":"principal/1","value":...}) and certificates
-- (x5t#S256). Acceptance (ada_accept_action_v4) and execution
-- (ada_claim_action_execution_v1) derive the full dependency set and refuse
-- any request touching a revoked subject.
--
-- This migration records WHO authorized each scoped revocation and appends the
-- event and its authorization atomically.
CREATE TABLE IF NOT EXISTS public.ada_revocation_authorizations (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  event_digest text NOT NULL CHECK (event_digest ~ '^[0-9a-f]{64}$'),
  request_jti text NOT NULL CHECK (length(request_jti) BETWEEN 1 AND 128),
  subject_type text NOT NULL CHECK (subject_type ~ '^[a-z][a-z_]{1,40}$'),
  subject_digest text NOT NULL CHECK (subject_digest ~ '^[0-9a-f]{64}$'),
  authority text NOT NULL CHECK (authority IN ('tenant','delegation')),
  revoker text NOT NULL CHECK (length(revoker) BETWEEN 1 AND 2048),
  revoker_key_id text NOT NULL CHECK (length(revoker_key_id) BETWEEN 1 AND 512),
  revoker_key_thumbprint text NOT NULL CHECK (revoker_key_thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
  scope_chain_digest text CHECK (scope_chain_digest IS NULL OR scope_chain_digest ~ '^[0-9a-f]{64}$'),
  scope_hop integer CHECK (scope_hop IS NULL OR scope_hop BETWEEN 0 AND 63),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, event_digest),
  UNIQUE (tenant_id, request_jti),
  FOREIGN KEY (tenant_id, event_digest) REFERENCES public.ada_revocation_events(tenant_id, event_digest),
  CHECK ((authority = 'delegation') = (scope_chain_digest IS NOT NULL AND scope_hop IS NOT NULL))
);
DROP TRIGGER IF EXISTS ada_revocation_authorizations_append_only ON public.ada_revocation_authorizations;
CREATE TRIGGER ada_revocation_authorizations_append_only
  BEFORE UPDATE OR DELETE ON public.ada_revocation_authorizations
  FOR EACH ROW EXECUTE FUNCTION public.ada_reject_immutable_ledger_mutation();
ALTER TABLE public.ada_revocation_authorizations ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ada_revocation_authorizations_tenant_read ON public.ada_revocation_authorizations;
CREATE POLICY ada_revocation_authorizations_tenant_read ON public.ada_revocation_authorizations
  FOR SELECT TO authenticated USING (EXISTS (
    SELECT 1 FROM public.ada_tenant_memberships m
     WHERE m.tenant_id=ada_revocation_authorizations.tenant_id AND m.user_id=(SELECT auth.uid())));
REVOKE ALL ON TABLE public.ada_revocation_authorizations FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON TABLE public.ada_revocation_authorizations TO authenticated, service_role;
CREATE INDEX IF NOT EXISTS ada_revocation_events_revoked_digest_idx
  ON public.ada_revocation_events(tenant_id, revoked_digest);

CREATE OR REPLACE FUNCTION public.ada_append_authorized_revocation_v1(
  p_tenant_id uuid, p_expected_epoch bigint, p_authorization jsonb, p_signed_request text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_event jsonb;
  v_digest text := pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_signed_request,'UTF8')),'hex');
BEGIN
  IF pg_catalog.jsonb_typeof(p_authorization) IS DISTINCT FROM 'object'
     OR p_authorization->>'event_digest' IS DISTINCT FROM v_digest THEN
    RAISE EXCEPTION 'adae:revocation_authorization_mismatch authorization does not bind the signed request'
      USING ERRCODE='22023';
  END IF;
  v_event := public.ada_append_revocation_event(
    p_tenant_id, p_expected_epoch, p_authorization->>'subject_digest',
    p_authorization->>'reason_code', pg_catalog.to_timestamp((p_authorization->>'effective_at')::bigint),
    v_digest, p_signed_request);
  INSERT INTO public.ada_revocation_authorizations(
    tenant_id,event_digest,request_jti,subject_type,subject_digest,authority,revoker,
    revoker_key_id,revoker_key_thumbprint,scope_chain_digest,scope_hop
  ) VALUES (
    p_tenant_id, v_digest, p_authorization->>'jti', p_authorization->>'subject_type',
    p_authorization->>'subject_digest', p_authorization->>'authority', p_authorization->>'revoker',
    p_authorization->>'revoker_key_id', p_authorization->>'revoker_key_thumbprint',
    p_authorization->>'scope_chain_digest', (p_authorization->>'scope_hop')::integer
  );
  RETURN v_event;
END
$$;
REVOKE ALL ON FUNCTION public.ada_append_authorized_revocation_v1(uuid,bigint,jsonb,text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ada_append_authorized_revocation_v1(uuid,bigint,jsonb,text) TO service_role;
