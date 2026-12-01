CREATE EXTENSION IF NOT EXISTS pgcrypto;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN CREATE ROLE anon; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN CREATE ROLE authenticated; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN CREATE ROLE service_role; END IF;
END $$;
ALTER ROLE service_role BYPASSRLS;
CREATE SCHEMA IF NOT EXISTS auth;
CREATE TABLE IF NOT EXISTS auth.users (
  id uuid PRIMARY KEY, aud text, role text, email text UNIQUE, encrypted_password text,
  raw_app_meta_data jsonb, raw_user_meta_data jsonb, created_at timestamptz, updated_at timestamptz
);
CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid
$$;
CREATE TABLE IF NOT EXISTS public.ada_tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), display_name text NOT NULL,
  created_by uuid NOT NULL REFERENCES auth.users(id)
);
CREATE TABLE IF NOT EXISTS public.ada_tenant_memberships (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  user_id uuid NOT NULL REFERENCES auth.users(id), role text NOT NULL,
  PRIMARY KEY (tenant_id, user_id)
);
GRANT SELECT ON public.ada_tenant_memberships TO authenticated;
CREATE TABLE IF NOT EXISTS public.ada_revocations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  subject_type text NOT NULL,
  subject_digest text NOT NULL,
  authority_key_id text NOT NULL,
  reason_code text NOT NULL,
  effective_at timestamptz NOT NULL,
  revocation_jws text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(tenant_id,subject_type,subject_digest)
);
CREATE TABLE IF NOT EXISTS public.ada_request_nonces (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id), nonce text NOT NULL,
  expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(tenant_id,nonce)
);
CREATE TABLE IF NOT EXISTS public.ada_delegation_usage (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id), delegation_digest text NOT NULL,
  calls bigint NOT NULL DEFAULT 0 CHECK(calls>=0), spend_minor numeric(24,0) NOT NULL DEFAULT 0 CHECK(spend_minor>=0),
  currency text, updated_at timestamptz NOT NULL DEFAULT now(),
  max_calls bigint CHECK(max_calls IS NULL OR max_calls>0),
  max_spend_minor numeric(24,0) CHECK(max_spend_minor IS NULL OR max_spend_minor>=0),
  PRIMARY KEY(tenant_id,delegation_digest)
);
CREATE TABLE IF NOT EXISTS public.ada_accepted_actions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), sequence_id bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id), action_jti text NOT NULL, action_digest text NOT NULL,
  agent_id text NOT NULL, delegation_digest text NOT NULL, previous_action_digest text,
  accepted_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(tenant_id,action_digest), UNIQUE(tenant_id,action_jti)
);
CREATE INDEX IF NOT EXISTS ada_accepted_actions_chain_idx
  ON public.ada_accepted_actions(tenant_id,agent_id,delegation_digest,sequence_id DESC);
CREATE TABLE IF NOT EXISTS public.ada_attestation_objects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  object_kind text NOT NULL, object_digest text NOT NULL, jti text, issuer text, subject text,
  issued_at timestamptz, expires_at timestamptz, compact_jws text NOT NULL, claims jsonb NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(tenant_id,object_kind,object_digest), UNIQUE(tenant_id,object_kind,jti)
);
CREATE TABLE IF NOT EXISTS public.ada_verification_results (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  bundle_digest text NOT NULL, profile_version text NOT NULL, trust_policy_version text NOT NULL,
  result_digest text NOT NULL, result_json jsonb NOT NULL, verified_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(tenant_id,bundle_digest,trust_policy_version)
);
CREATE OR REPLACE FUNCTION public.ada_guard_delegation_usage_update()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.max_calls IS DISTINCT FROM OLD.max_calls OR NEW.max_spend_minor IS DISTINCT FROM OLD.max_spend_minor THEN
    RAISE EXCEPTION 'signed ADA delegation budget ceilings are immutable' USING ERRCODE='23514';
  END IF;
  IF OLD.currency IS NOT NULL AND NEW.currency IS DISTINCT FROM OLD.currency THEN
    RAISE EXCEPTION 'ADA delegation usage currency is immutable' USING ERRCODE='23514';
  END IF;
  IF NEW.calls <> OLD.calls+1 THEN RAISE EXCEPTION 'ADA call counter must advance by one' USING ERRCODE='23514'; END IF;
  IF NEW.spend_minor < OLD.spend_minor THEN RAISE EXCEPTION 'ADA spend counter cannot decrease' USING ERRCODE='23514'; END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS ada_delegation_usage_guard_update ON public.ada_delegation_usage;
CREATE TRIGGER ada_delegation_usage_guard_update BEFORE UPDATE ON public.ada_delegation_usage
FOR EACH ROW EXECUTE FUNCTION public.ada_guard_delegation_usage_update();
CREATE OR REPLACE FUNCTION public.ada_reject_immutable_ledger_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'append-only ADA ledger'; END $$;
DROP TRIGGER IF EXISTS ada_request_nonces_append_only ON public.ada_request_nonces;
CREATE TRIGGER ada_request_nonces_append_only BEFORE UPDATE OR DELETE ON public.ada_request_nonces
FOR EACH ROW EXECUTE FUNCTION public.ada_reject_immutable_ledger_mutation();
CREATE OR REPLACE FUNCTION public.ada_consume_action_bundle(uuid,jsonb,jsonb,jsonb,jsonb)
RETURNS jsonb LANGUAGE sql AS $$ SELECT '{}'::jsonb $$;

