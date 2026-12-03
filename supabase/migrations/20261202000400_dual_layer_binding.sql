-- ADAE hardening v1 / item 4 + M3: dual-layer binding registries.
--
-- * ada_tenant_trust_domains: the tenant is derived from the verified SPIFFE
--   trust domain of the mTLS peer / JWT-SVID, never from a raw IdP claim.
-- * ada_principal_workload_bindings: which SPIFFE workloads may act for an
--   application principal when the final delegatee is not itself a SPIFFE ID.
-- Both are admin-managed (no service_role DML); the runtime only reads them.
CREATE TABLE IF NOT EXISTS public.ada_tenant_trust_domains (
  trust_domain text PRIMARY KEY CHECK (trust_domain ~ '^[a-z0-9._-]{1,255}$'),
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS public.ada_principal_workload_bindings (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  principal text NOT NULL CHECK (length(principal) BETWEEN 1 AND 2048),
  spiffe_id text NOT NULL CHECK (spiffe_id ~ '^spiffe://[a-z0-9._-]+(/[A-Za-z0-9._~!$&''()*+,;=:@%-]+)+$'),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, principal, spiffe_id)
);
ALTER TABLE public.ada_tenant_trust_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ada_principal_workload_bindings ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ada_tenant_trust_domains_tenant_read ON public.ada_tenant_trust_domains;
CREATE POLICY ada_tenant_trust_domains_tenant_read ON public.ada_tenant_trust_domains
  FOR SELECT TO authenticated USING (EXISTS (SELECT 1 FROM public.ada_tenant_memberships m
    WHERE m.tenant_id=ada_tenant_trust_domains.tenant_id AND m.user_id=(SELECT auth.uid())));
DROP POLICY IF EXISTS ada_principal_workload_bindings_tenant_read ON public.ada_principal_workload_bindings;
CREATE POLICY ada_principal_workload_bindings_tenant_read ON public.ada_principal_workload_bindings
  FOR SELECT TO authenticated USING (EXISTS (SELECT 1 FROM public.ada_tenant_memberships m
    WHERE m.tenant_id=ada_principal_workload_bindings.tenant_id AND m.user_id=(SELECT auth.uid())));
REVOKE ALL ON TABLE public.ada_tenant_trust_domains, public.ada_principal_workload_bindings
  FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON TABLE public.ada_tenant_trust_domains, public.ada_principal_workload_bindings
  TO authenticated, service_role;
