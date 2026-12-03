-- ADAE standalone schema baseline exported from the maintainer's Supabase project (project reference redacted).
-- Scope: public tables, constraints, indexes, RLS policies, comments, functions,
-- triggers and ACLs whose names begin ada_. No legacy agent_ or provenance tables.
-- Prerequisites: Supabase-managed auth.users and roles anon/authenticated/service_role.
CREATE SCHEMA IF NOT EXISTS extensions;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;
CREATE TABLE public.ada_accepted_actions (
  id uuid DEFAULT gen_random_uuid() NOT NULL,
  sequence_id bigint GENERATED ALWAYS AS IDENTITY NOT NULL,
  tenant_id uuid NOT NULL,
  action_jti text NOT NULL,
  action_digest text NOT NULL,
  agent_id text NOT NULL,
  delegation_digest text NOT NULL,
  previous_action_digest text,
  accepted_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_attestation_objects (
  id uuid DEFAULT gen_random_uuid() NOT NULL,
  tenant_id uuid NOT NULL,
  object_kind text NOT NULL,
  object_digest text NOT NULL,
  jti text NOT NULL,
  issuer text NOT NULL,
  subject text,
  issued_at timestamp with time zone,
  expires_at timestamp with time zone,
  compact_jws text NOT NULL,
  claims jsonb NOT NULL,
  received_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_audit_events (
  id bigint GENERATED ALWAYS AS IDENTITY NOT NULL,
  tenant_id uuid NOT NULL,
  actor_user_id uuid,
  event_type text NOT NULL,
  object_digest text,
  event_payload jsonb DEFAULT '{}'::jsonb NOT NULL,
  previous_event_hash text,
  event_hash text NOT NULL,
  occurred_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_controller_metadata (
  id uuid DEFAULT gen_random_uuid() NOT NULL,
  tenant_id uuid NOT NULL,
  controller_origin text NOT NULL,
  metadata_digest text NOT NULL,
  allowed_issuers jsonb NOT NULL,
  organization_subject text NOT NULL,
  retrieved_at timestamp with time zone NOT NULL,
  expires_at timestamp with time zone NOT NULL,
  metadata_jws text NOT NULL,
  added_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_controller_policies (
  tenant_id uuid NOT NULL,
  controller_origin text NOT NULL,
  issuer_subjects jsonb NOT NULL,
  organization_id text NOT NULL,
  status text DEFAULT 'active'::text NOT NULL,
  updated_by uuid,
  updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_delegation_usage (
  tenant_id uuid NOT NULL,
  delegation_digest text NOT NULL,
  calls bigint DEFAULT 0 NOT NULL,
  spend_minor numeric(24,0) DEFAULT 0 NOT NULL,
  currency text,
  updated_at timestamp with time zone DEFAULT now() NOT NULL,
  max_calls bigint,
  max_spend_minor numeric(24,0)
);

CREATE TABLE public.ada_principal_policies (
  tenant_id uuid NOT NULL,
  principal_id text NOT NULL,
  authority_subjects jsonb NOT NULL,
  approver_subjects jsonb NOT NULL,
  capability_ceiling jsonb NOT NULL,
  organization_id text NOT NULL,
  updated_by uuid,
  updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_request_nonces (
  tenant_id uuid NOT NULL,
  nonce text NOT NULL,
  expires_at timestamp with time zone NOT NULL,
  created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_revocations (
  id uuid DEFAULT gen_random_uuid() NOT NULL,
  tenant_id uuid NOT NULL,
  subject_type text NOT NULL,
  subject_digest text NOT NULL,
  authority_key_id text NOT NULL,
  reason_code text NOT NULL,
  effective_at timestamp with time zone NOT NULL,
  revocation_jws text NOT NULL,
  received_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_tenant_memberships (
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL,
  role text NOT NULL,
  created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_tenants (
  id uuid DEFAULT gen_random_uuid() NOT NULL,
  display_name text NOT NULL,
  created_by uuid NOT NULL,
  created_at timestamp with time zone DEFAULT now() NOT NULL,
  require_executor_confirmation boolean DEFAULT true NOT NULL,
  trust_policy_version text DEFAULT 'ada-trust-policy/1'::text NOT NULL
);

CREATE TABLE public.ada_trust_anchor_approvals (
  id uuid DEFAULT gen_random_uuid() NOT NULL,
  tenant_id uuid NOT NULL,
  trust_anchor_id uuid NOT NULL,
  approver_id uuid NOT NULL,
  decision text NOT NULL,
  decision_digest text NOT NULL,
  evidence_digest text,
  created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_trust_anchor_challenges (
  id uuid DEFAULT gen_random_uuid() NOT NULL,
  tenant_id uuid NOT NULL,
  trust_anchor_id uuid NOT NULL,
  issued_by uuid NOT NULL,
  challenge_message text NOT NULL,
  message_digest text NOT NULL,
  expires_at timestamp with time zone NOT NULL,
  used_at timestamp with time zone,
  created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_trust_anchor_events (
  id bigint GENERATED ALWAYS AS IDENTITY NOT NULL,
  tenant_id uuid NOT NULL,
  trust_anchor_id uuid NOT NULL,
  actor_user_id uuid,
  event_type text NOT NULL,
  event_payload jsonb DEFAULT '{}'::jsonb NOT NULL,
  previous_event_hash text,
  event_hash text NOT NULL,
  occurred_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_trust_anchor_proofs (
  id uuid DEFAULT gen_random_uuid() NOT NULL,
  tenant_id uuid NOT NULL,
  trust_anchor_id uuid NOT NULL,
  challenge_id uuid NOT NULL,
  verified_by uuid NOT NULL,
  signature_b64url text NOT NULL,
  message_digest text NOT NULL,
  verification_profile text DEFAULT 'ada-ed25519-pop/1'::text NOT NULL,
  verified_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ada_trust_anchors (
  id uuid DEFAULT gen_random_uuid() NOT NULL,
  tenant_id uuid NOT NULL,
  key_id text NOT NULL,
  key_type text NOT NULL,
  subject text NOT NULL,
  public_jwk jsonb NOT NULL,
  added_by uuid,
  added_at timestamp with time zone DEFAULT now() NOT NULL,
  valid_from timestamp with time zone,
  valid_until timestamp with time zone,
  status text DEFAULT 'pending'::text NOT NULL,
  revoked_at timestamp with time zone,
  jwk_thumbprint text,
  rotation_from uuid,
  proof_verified_at timestamp with time zone,
  activated_at timestamp with time zone,
  activated_by uuid,
  last_changed_by uuid
);

CREATE TABLE public.ada_verification_results (
  id uuid DEFAULT gen_random_uuid() NOT NULL,
  tenant_id uuid NOT NULL,
  bundle_digest text NOT NULL,
  profile_version text NOT NULL,
  trust_policy_version text NOT NULL,
  result_digest text NOT NULL,
  result_json jsonb NOT NULL,
  verified_at timestamp with time zone DEFAULT now() NOT NULL
);

ALTER TABLE public.ada_accepted_actions ADD CONSTRAINT ada_accepted_actions_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_attestation_objects ADD CONSTRAINT ada_attestation_objects_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_audit_events ADD CONSTRAINT ada_audit_events_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_controller_metadata ADD CONSTRAINT ada_controller_metadata_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_controller_policies ADD CONSTRAINT ada_controller_policies_pkey PRIMARY KEY (tenant_id, controller_origin);

ALTER TABLE public.ada_delegation_usage ADD CONSTRAINT ada_delegation_usage_pkey PRIMARY KEY (tenant_id, delegation_digest);

ALTER TABLE public.ada_principal_policies ADD CONSTRAINT ada_principal_policies_pkey PRIMARY KEY (tenant_id, principal_id);

ALTER TABLE public.ada_request_nonces ADD CONSTRAINT ada_request_nonces_pkey PRIMARY KEY (tenant_id, nonce);

ALTER TABLE public.ada_revocations ADD CONSTRAINT ada_revocations_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_tenant_memberships ADD CONSTRAINT ada_tenant_memberships_pkey PRIMARY KEY (tenant_id, user_id);

ALTER TABLE public.ada_tenants ADD CONSTRAINT ada_tenants_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_trust_anchor_approvals ADD CONSTRAINT ada_trust_anchor_approvals_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_trust_anchor_challenges ADD CONSTRAINT ada_trust_anchor_challenges_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_trust_anchor_events ADD CONSTRAINT ada_trust_anchor_events_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_trust_anchor_proofs ADD CONSTRAINT ada_trust_anchor_proofs_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_verification_results ADD CONSTRAINT ada_verification_results_pkey PRIMARY KEY (id);

ALTER TABLE public.ada_accepted_actions ADD CONSTRAINT ada_accepted_actions_sequence_id_key UNIQUE (sequence_id);

ALTER TABLE public.ada_accepted_actions ADD CONSTRAINT ada_accepted_actions_tenant_id_action_digest_key UNIQUE (tenant_id, action_digest);

ALTER TABLE public.ada_accepted_actions ADD CONSTRAINT ada_accepted_actions_tenant_id_action_jti_key UNIQUE (tenant_id, action_jti);

ALTER TABLE public.ada_attestation_objects ADD CONSTRAINT ada_attestation_objects_tenant_id_object_kind_jti_key UNIQUE (tenant_id, object_kind, jti);

ALTER TABLE public.ada_attestation_objects ADD CONSTRAINT ada_attestation_objects_tenant_id_object_kind_object_digest_key UNIQUE (tenant_id, object_kind, object_digest);

ALTER TABLE public.ada_audit_events ADD CONSTRAINT ada_audit_events_tenant_id_event_hash_key UNIQUE (tenant_id, event_hash);

ALTER TABLE public.ada_controller_metadata ADD CONSTRAINT ada_controller_metadata_tenant_id_controller_origin_metadat_key UNIQUE (tenant_id, controller_origin, metadata_digest);

ALTER TABLE public.ada_revocations ADD CONSTRAINT ada_revocations_tenant_id_subject_type_subject_digest_key UNIQUE (tenant_id, subject_type, subject_digest);

ALTER TABLE public.ada_trust_anchor_approvals ADD CONSTRAINT ada_trust_anchor_approvals_tenant_id_trust_anchor_id_approv_key UNIQUE (tenant_id, trust_anchor_id, approver_id);

ALTER TABLE public.ada_trust_anchor_challenges ADD CONSTRAINT ada_trust_anchor_challenges_id_tenant_key UNIQUE (id, tenant_id);

ALTER TABLE public.ada_trust_anchor_proofs ADD CONSTRAINT ada_trust_anchor_proofs_anchor_once UNIQUE (tenant_id, trust_anchor_id);

ALTER TABLE public.ada_trust_anchor_proofs ADD CONSTRAINT ada_trust_anchor_proofs_challenge_id_key UNIQUE (challenge_id);

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_tenant_id_key_type_key_id_key UNIQUE (tenant_id, key_type, key_id);

ALTER TABLE public.ada_verification_results ADD CONSTRAINT ada_verification_results_tenant_id_bundle_digest_trust_poli_key UNIQUE (tenant_id, bundle_digest, trust_policy_version);

ALTER TABLE public.ada_attestation_objects ADD CONSTRAINT ada_attestation_objects_claims_check CHECK (jsonb_typeof(claims) = 'object'::text);

ALTER TABLE public.ada_attestation_objects ADD CONSTRAINT ada_attestation_objects_object_kind_check CHECK (object_kind = ANY (ARRAY['agent_passport'::text, 'workload_identity_token'::text, 'principal_authorization'::text, 'authority_assertion'::text, 'root_delegation'::text, 'child_delegation'::text, 'mandate_assertion'::text, 'organization_acceptance'::text, 'agent_action'::text, 'executor_receipt'::text, 'revocation'::text]));

ALTER TABLE public.ada_audit_events ADD CONSTRAINT ada_audit_events_event_hash_check CHECK (event_hash ~ '^[a-f0-9]{64}$'::text);

ALTER TABLE public.ada_controller_metadata ADD CONSTRAINT ada_controller_metadata_allowed_issuers_check CHECK (jsonb_typeof(allowed_issuers) = 'array'::text);

ALTER TABLE public.ada_controller_metadata ADD CONSTRAINT ada_controller_metadata_check CHECK (expires_at > retrieved_at);

ALTER TABLE public.ada_controller_metadata ADD CONSTRAINT ada_controller_metadata_metadata_digest_check CHECK (metadata_digest ~ '^sha256:[0-9a-f]{64}$'::text);

ALTER TABLE public.ada_controller_policies ADD CONSTRAINT ada_controller_policies_issuer_subjects_check CHECK (jsonb_typeof(issuer_subjects) = 'array'::text);

ALTER TABLE public.ada_controller_policies ADD CONSTRAINT ada_controller_policies_status_check CHECK (status = ANY (ARRAY['active'::text, 'suspended'::text, 'revoked'::text]));

ALTER TABLE public.ada_delegation_usage ADD CONSTRAINT ada_delegation_usage_calls_check CHECK (calls >= 0);

ALTER TABLE public.ada_delegation_usage ADD CONSTRAINT ada_delegation_usage_currency_check CHECK (currency IS NULL OR currency ~ '^[A-Z]{3}$'::text);

ALTER TABLE public.ada_delegation_usage ADD CONSTRAINT ada_delegation_usage_max_calls_check CHECK (max_calls IS NULL OR max_calls > 0);

ALTER TABLE public.ada_delegation_usage ADD CONSTRAINT ada_delegation_usage_max_spend_check CHECK (max_spend_minor IS NULL OR max_spend_minor >= 0::numeric);

ALTER TABLE public.ada_delegation_usage ADD CONSTRAINT ada_delegation_usage_spend_minor_check CHECK (spend_minor >= 0::numeric);

ALTER TABLE public.ada_principal_policies ADD CONSTRAINT ada_principal_policies_approver_subjects_check CHECK (jsonb_typeof(approver_subjects) = 'array'::text);

ALTER TABLE public.ada_principal_policies ADD CONSTRAINT ada_principal_policies_authority_subjects_check CHECK (jsonb_typeof(authority_subjects) = 'array'::text);

ALTER TABLE public.ada_principal_policies ADD CONSTRAINT ada_principal_policies_capability_ceiling_check CHECK (jsonb_typeof(capability_ceiling) = 'array'::text);

ALTER TABLE public.ada_revocations ADD CONSTRAINT ada_revocations_subject_type_check CHECK (subject_type = ANY (ARRAY['passport'::text, 'delegation'::text, 'agent_key'::text, 'issuer_key'::text, 'executor_key'::text, 'organization_key'::text, 'principal_approval_key'::text, 'authority_source_key'::text, 'workload_identity_issuer_key'::text, 'trust_anchor_key'::text]));

ALTER TABLE public.ada_tenant_memberships ADD CONSTRAINT ada_tenant_memberships_role_check CHECK (role = ANY (ARRAY['owner'::text, 'admin'::text, 'security_admin'::text, 'auditor'::text, 'verifier'::text, 'viewer'::text]));

ALTER TABLE public.ada_tenants ADD CONSTRAINT ada_tenants_display_name_check CHECK (length(btrim(display_name)) >= 1 AND length(btrim(display_name)) <= 160);

ALTER TABLE public.ada_trust_anchor_approvals ADD CONSTRAINT ada_trust_anchor_approvals_decision_check CHECK (decision = ANY (ARRAY['approve'::text, 'reject'::text]));

ALTER TABLE public.ada_trust_anchor_approvals ADD CONSTRAINT ada_trust_anchor_approvals_decision_digest_check CHECK (decision_digest ~ '^[a-f0-9]{64}$'::text);

ALTER TABLE public.ada_trust_anchor_approvals ADD CONSTRAINT ada_trust_anchor_approvals_evidence_digest_check CHECK (evidence_digest IS NULL OR evidence_digest ~ '^[a-f0-9]{64}$'::text);

ALTER TABLE public.ada_trust_anchor_challenges ADD CONSTRAINT ada_trust_anchor_challenges_expiry_check CHECK (expires_at > created_at);

ALTER TABLE public.ada_trust_anchor_challenges ADD CONSTRAINT ada_trust_anchor_challenges_message_digest_check CHECK (message_digest ~ '^[a-f0-9]{64}$'::text);

ALTER TABLE public.ada_trust_anchor_events ADD CONSTRAINT ada_trust_anchor_events_event_hash_check CHECK (event_hash ~ '^[a-f0-9]{64}$'::text);

ALTER TABLE public.ada_trust_anchor_events ADD CONSTRAINT ada_trust_anchor_events_event_payload_check CHECK (jsonb_typeof(event_payload) = 'object'::text);

ALTER TABLE public.ada_trust_anchor_events ADD CONSTRAINT ada_trust_anchor_events_event_type_check CHECK (event_type = ANY (ARRAY['anchor_proposed'::text, 'challenge_issued'::text, 'proof_verified'::text, 'approval_recorded'::text, 'anchor_activated'::text, 'anchor_rotated_out'::text, 'anchor_suspended'::text, 'anchor_revoked'::text]));

ALTER TABLE public.ada_trust_anchor_proofs ADD CONSTRAINT ada_trust_anchor_proofs_message_digest_check CHECK (message_digest ~ '^[a-f0-9]{64}$'::text);

ALTER TABLE public.ada_trust_anchor_proofs ADD CONSTRAINT ada_trust_anchor_proofs_signature_b64url_check CHECK (signature_b64url ~ '^[A-Za-z0-9_-]{86}$'::text);

ALTER TABLE public.ada_trust_anchor_proofs ADD CONSTRAINT ada_trust_anchor_proofs_verification_profile_check CHECK (verification_profile = 'ada-ed25519-pop/1'::text);

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_key_type_check CHECK (key_type = ANY (ARRAY['passport_issuer'::text, 'workload_identity_issuer'::text, 'root_authority'::text, 'principal_approval'::text, 'authority_source'::text, 'organization'::text, 'executor'::text, 'revocation_authority'::text]));

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_public_jwk_check CHECK (jsonb_typeof(public_jwk) = 'object'::text);

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_revoked_at_check CHECK ((status = 'revoked'::text) = (revoked_at IS NOT NULL));

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_status_check CHECK (status = ANY (ARRAY['pending'::text, 'active'::text, 'retiring'::text, 'suspended'::text, 'revoked'::text]));

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_thumbprint_check CHECK (jwk_thumbprint IS NULL OR jwk_thumbprint ~ '^[A-Za-z0-9_-]{43}$'::text);

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_validity_check CHECK (valid_until IS NULL OR valid_from IS NULL OR valid_until > valid_from);

ALTER TABLE public.ada_verification_results ADD CONSTRAINT ada_verification_results_bundle_digest_check CHECK (bundle_digest ~ '^sha256:[0-9a-f]{64}$'::text);

ALTER TABLE public.ada_verification_results ADD CONSTRAINT ada_verification_results_result_digest_check CHECK (result_digest ~ '^sha256:[0-9a-f]{64}$'::text);

ALTER TABLE public.ada_verification_results ADD CONSTRAINT ada_verification_results_result_json_check CHECK (jsonb_typeof(result_json) = 'object'::text);

ALTER TABLE public.ada_accepted_actions ADD CONSTRAINT ada_accepted_actions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_attestation_objects ADD CONSTRAINT ada_attestation_objects_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_audit_events ADD CONSTRAINT ada_audit_events_actor_user_id_fkey FOREIGN KEY (actor_user_id) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_audit_events ADD CONSTRAINT ada_audit_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_controller_metadata ADD CONSTRAINT ada_controller_metadata_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_controller_policies ADD CONSTRAINT ada_controller_policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_controller_policies ADD CONSTRAINT ada_controller_policies_updated_by_fkey FOREIGN KEY (updated_by) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_delegation_usage ADD CONSTRAINT ada_delegation_usage_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_principal_policies ADD CONSTRAINT ada_principal_policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_principal_policies ADD CONSTRAINT ada_principal_policies_updated_by_fkey FOREIGN KEY (updated_by) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_request_nonces ADD CONSTRAINT ada_request_nonces_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_revocations ADD CONSTRAINT ada_revocations_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_tenant_memberships ADD CONSTRAINT ada_tenant_memberships_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_tenant_memberships ADD CONSTRAINT ada_tenant_memberships_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_tenants ADD CONSTRAINT ada_tenants_created_by_fkey FOREIGN KEY (created_by) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_approvals ADD CONSTRAINT ada_trust_anchor_approvals_approver_id_fkey FOREIGN KEY (approver_id) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_approvals ADD CONSTRAINT ada_trust_anchor_approvals_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_approvals ADD CONSTRAINT ada_trust_anchor_approvals_trust_anchor_id_fkey FOREIGN KEY (trust_anchor_id) REFERENCES ada_trust_anchors(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_challenges ADD CONSTRAINT ada_trust_anchor_challenges_issued_by_fkey FOREIGN KEY (issued_by) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_challenges ADD CONSTRAINT ada_trust_anchor_challenges_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_challenges ADD CONSTRAINT ada_trust_anchor_challenges_trust_anchor_id_fkey FOREIGN KEY (trust_anchor_id) REFERENCES ada_trust_anchors(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_events ADD CONSTRAINT ada_trust_anchor_events_actor_user_id_fkey FOREIGN KEY (actor_user_id) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_events ADD CONSTRAINT ada_trust_anchor_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_events ADD CONSTRAINT ada_trust_anchor_events_trust_anchor_id_fkey FOREIGN KEY (trust_anchor_id) REFERENCES ada_trust_anchors(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_proofs ADD CONSTRAINT ada_trust_anchor_proofs_challenge_id_fkey FOREIGN KEY (challenge_id) REFERENCES ada_trust_anchor_challenges(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_proofs ADD CONSTRAINT ada_trust_anchor_proofs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_proofs ADD CONSTRAINT ada_trust_anchor_proofs_trust_anchor_id_fkey FOREIGN KEY (trust_anchor_id) REFERENCES ada_trust_anchors(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchor_proofs ADD CONSTRAINT ada_trust_anchor_proofs_verified_by_fkey FOREIGN KEY (verified_by) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_activated_by_fkey FOREIGN KEY (activated_by) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_added_by_fkey FOREIGN KEY (added_by) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_last_changed_by_fkey FOREIGN KEY (last_changed_by) REFERENCES auth.users(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_rotation_from_fkey FOREIGN KEY (rotation_from) REFERENCES ada_trust_anchors(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_trust_anchors ADD CONSTRAINT ada_trust_anchors_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

ALTER TABLE public.ada_verification_results ADD CONSTRAINT ada_verification_results_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES ada_tenants(id) ON DELETE RESTRICT;

CREATE INDEX ada_accepted_actions_chain_idx ON public.ada_accepted_actions USING btree (tenant_id, agent_id, delegation_digest, sequence_id DESC);

CREATE INDEX ada_accepted_actions_time_idx ON public.ada_accepted_actions USING btree (tenant_id, accepted_at DESC);

CREATE INDEX ada_objects_subject_idx ON public.ada_attestation_objects USING btree (tenant_id, subject, received_at DESC);

CREATE INDEX ada_objects_issuer_idx ON public.ada_attestation_objects USING btree (tenant_id, issuer, received_at DESC);

CREATE INDEX ada_objects_kind_time_idx ON public.ada_attestation_objects USING btree (tenant_id, object_kind, received_at DESC);

CREATE INDEX ada_objects_jti_idx ON public.ada_attestation_objects USING btree (tenant_id, jti);

CREATE INDEX ada_audit_events_tenant_time_idx ON public.ada_audit_events USING btree (tenant_id, occurred_at DESC);

CREATE INDEX ada_audit_events_actor_user_idx ON public.ada_audit_events USING btree (actor_user_id);

CREATE INDEX ada_controller_metadata_origin_idx ON public.ada_controller_metadata USING btree (tenant_id, controller_origin, expires_at DESC);

CREATE INDEX ada_controller_policies_updated_by_idx ON public.ada_controller_policies USING btree (updated_by);

CREATE INDEX ada_principal_policies_org_idx ON public.ada_principal_policies USING btree (tenant_id, organization_id);

CREATE INDEX ada_principal_policies_updated_by_idx ON public.ada_principal_policies USING btree (updated_by);

CREATE INDEX ada_request_nonces_expiry_idx ON public.ada_request_nonces USING btree (expires_at);

CREATE INDEX ada_revocations_effective_idx ON public.ada_revocations USING btree (tenant_id, effective_at DESC);

CREATE INDEX ada_memberships_user_idx ON public.ada_tenant_memberships USING btree (user_id, tenant_id);

CREATE INDEX ada_tenants_created_by_idx ON public.ada_tenants USING btree (created_by);

CREATE INDEX ada_trust_anchor_approvals_lookup_idx ON public.ada_trust_anchor_approvals USING btree (tenant_id, trust_anchor_id, decision);

CREATE INDEX ada_trust_anchor_challenges_expiry_idx ON public.ada_trust_anchor_challenges USING btree (expires_at) WHERE (used_at IS NULL);

CREATE INDEX ada_trust_anchor_events_timeline_idx ON public.ada_trust_anchor_events USING btree (tenant_id, trust_anchor_id, id DESC);

CREATE INDEX ada_trust_anchors_subject_idx ON public.ada_trust_anchors USING btree (tenant_id, subject, key_type);

CREATE INDEX ada_trust_anchors_added_by_idx ON public.ada_trust_anchors USING btree (added_by);

CREATE INDEX ada_verification_results_time_idx ON public.ada_verification_results USING btree (tenant_id, verified_at DESC);

ALTER TABLE public.ada_accepted_actions ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_attestation_objects ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_audit_events ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_controller_metadata ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_controller_policies ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_delegation_usage ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_principal_policies ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_request_nonces ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_revocations ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_tenant_memberships ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_tenants ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_trust_anchor_approvals ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_trust_anchor_challenges ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_trust_anchor_events ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_trust_anchor_proofs ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_trust_anchors ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ada_verification_results ENABLE ROW LEVEL SECURITY;

CREATE POLICY "ada_accepted_actions tenant members read" ON public.ada_accepted_actions AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_accepted_actions.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ada_attestation_objects tenant members read" ON public.ada_attestation_objects AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_attestation_objects.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ada_audit_events tenant members read" ON public.ada_audit_events AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_audit_events.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ada_controller_metadata tenant members read" ON public.ada_controller_metadata AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_controller_metadata.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ADA controller policies readable by tenant members" ON public.ada_controller_policies AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_controller_policies.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ada_delegation_usage tenant members read" ON public.ada_delegation_usage AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_delegation_usage.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ADA principal policies readable by tenant members" ON public.ada_principal_policies AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_principal_policies.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ada_request_nonces tenant members read" ON public.ada_request_nonces AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_request_nonces.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ada_revocations tenant members read" ON public.ada_revocations AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_revocations.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ADA membership self read" ON public.ada_tenant_memberships AS permissive FOR SELECT TO authenticated USING ((user_id = ( SELECT auth.uid() AS uid)));

CREATE POLICY "ADA tenants readable by members" ON public.ada_tenants AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_tenants.id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ADA trust anchor approvals readable by tenant members" ON public.ada_trust_anchor_approvals AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_trust_anchor_approvals.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "deny client access to trust anchor challenges" ON public.ada_trust_anchor_challenges AS permissive FOR ALL TO anon, authenticated USING (false) WITH CHECK (false);

CREATE POLICY "ADA trust anchor events readable by tenant members" ON public.ada_trust_anchor_events AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_trust_anchor_events.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ADA trust anchor proofs readable by tenant members" ON public.ada_trust_anchor_proofs AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_trust_anchor_proofs.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ada_trust_anchors tenant members read" ON public.ada_trust_anchors AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_trust_anchors.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "ada_verification_results tenant members read" ON public.ada_verification_results AS permissive FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM ada_tenant_memberships m
  WHERE ((m.tenant_id = ada_verification_results.tenant_id) AND (m.user_id = ( SELECT auth.uid() AS uid))))));

COMMENT ON COLUMN public.ada_delegation_usage.max_calls IS 'Immutable max_calls from the verified signed delegation receipt; NULL means no call ceiling';

COMMENT ON COLUMN public.ada_delegation_usage.max_spend_minor IS 'Immutable minor-unit spending ceiling from the verified signed delegation receipt; NULL means no spend ceiling';

COMMENT ON TABLE public.ada_trust_anchor_approvals IS 'Append-only independent human approval records. Proposer cannot approve their own trust anchor; authenticated backend supplies actor ID from verified Supabase Auth JWT.';

COMMENT ON TABLE public.ada_trust_anchor_events IS 'Append-only per-tenant hash-chained trust-anchor lifecycle history.';

COMMENT ON TABLE public.ada_trust_anchor_proofs IS 'Append-only proof-of-possession evidence. Signature is verified by the trusted backend using the proposed Ed25519 public JWK before row insertion.';

-- ADAE PostgreSQL functions captured from the deployed schema.
CREATE OR REPLACE FUNCTION public.ada_activate_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_overlap_seconds integer DEFAULT 86400)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE a public.ada_trust_anchors%rowtype; old_anchor public.ada_trust_anchors%rowtype;
  ts timestamptz:=clock_timestamp(); retiring_until timestamptz;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.ada_tenant_memberships m
    WHERE m.tenant_id=p_tenant_id AND m.user_id=p_actor_id AND m.role IN ('owner','admin')) THEN
    RAISE EXCEPTION 'trust-anchor administrator membership required' USING ERRCODE='42501';
  END IF;
  IF p_overlap_seconds<0 OR p_overlap_seconds>2592000 THEN
    RAISE EXCEPTION 'rotation overlap must be between zero and 30 days' USING ERRCODE='22023';
  END IF;
  SELECT * INTO a FROM public.ada_trust_anchors
    WHERE tenant_id=p_tenant_id AND id=p_trust_anchor_id FOR UPDATE;
  IF NOT FOUND OR a.status<>'pending' OR a.proof_verified_at IS NULL
     OR a.valid_until IS NOT NULL AND a.valid_until<=ts
     OR a.added_by=p_actor_id
     OR NOT EXISTS (SELECT 1 FROM public.ada_trust_anchor_approvals ap
       WHERE ap.tenant_id=p_tenant_id AND ap.trust_anchor_id=p_trust_anchor_id AND ap.decision='approve')
     OR EXISTS (SELECT 1 FROM public.ada_trust_anchor_approvals ap
       WHERE ap.tenant_id=p_tenant_id AND ap.trust_anchor_id=p_trust_anchor_id AND ap.decision='reject') THEN
    RAISE EXCEPTION 'anchor requires proof, independent approval and valid pending status' USING ERRCODE='42501';
  END IF;
  IF a.rotation_from IS NOT NULL THEN
    PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id::text||'|'||a.subject,0));
    SELECT * INTO old_anchor FROM public.ada_trust_anchors
      WHERE tenant_id=p_tenant_id AND id=a.rotation_from FOR UPDATE;
    IF NOT FOUND OR old_anchor.status<>'active'
       OR old_anchor.valid_until IS NOT NULL AND old_anchor.valid_until<=ts THEN
      RAISE EXCEPTION 'rotation source is no longer active or valid' USING ERRCODE='22023';
    END IF;
    retiring_until:=ts+(p_overlap_seconds * interval '1 second');
    IF old_anchor.valid_until IS NOT NULL THEN
      retiring_until:=LEAST(retiring_until,old_anchor.valid_until);
    END IF;
    UPDATE public.ada_trust_anchors SET status='retiring',valid_until=retiring_until,last_changed_by=p_actor_id
      WHERE id=old_anchor.id;
  END IF;
  UPDATE public.ada_trust_anchors SET status='active',valid_from=ts,activated_at=ts,
    activated_by=p_actor_id,last_changed_by=p_actor_id WHERE id=p_trust_anchor_id;
  RETURN jsonb_build_object('trust_anchor_id',p_trust_anchor_id,'status','active',
    'activated_at',ts,'rotation_from',a.rotation_from,'previous_key_valid_until',retiring_until);
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_append_verification_audit()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'extensions'
AS $function$
declare
  actor uuid;
  previous_hash text;
  payload jsonb;
  next_hash text;
begin
  actor := nullif(new.result_json->>'request_actor_user_id', '')::uuid;
  if actor is not null and not exists (
    select 1 from public.ada_tenant_memberships m
    where m.tenant_id = new.tenant_id and m.user_id = actor
  ) then
    raise exception 'verification audit actor is not a member of this tenant';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(new.tenant_id::text || '|ada-audit', 0));

  select e.event_hash into previous_hash
  from public.ada_audit_events e
  where e.tenant_id = new.tenant_id
  order by e.id desc
  limit 1;

  payload := jsonb_build_object(
    'event_type', 'mandate_bundle_accepted',
    'verification_id', new.id,
    'bundle_digest', new.bundle_digest,
    'result_digest', new.result_digest,
    'profile_version', new.profile_version,
    'trust_policy_version', new.trust_policy_version,
    'actor_user_id', actor,
    'occurred_at', new.verified_at
  );

  next_hash := encode(
    extensions.digest(
      convert_to(coalesce(previous_hash, '') || '|' || payload::text, 'UTF8'),
      'sha256'
    ),
    'hex'
  );

  insert into public.ada_audit_events(
    tenant_id, actor_user_id, event_type, object_digest,
    event_payload, previous_event_hash, event_hash, occurred_at
  ) values (
    new.tenant_id, actor, 'mandate_bundle_accepted', new.bundle_digest,
    payload, previous_hash, next_hash, new.verified_at
  );
  return new;
end;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_approve_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_decision text, p_decision_digest text, p_evidence_digest text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE a public.ada_trust_anchors%rowtype; approval_id uuid:=gen_random_uuid();
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.ada_tenant_memberships m
    WHERE m.tenant_id=p_tenant_id AND m.user_id=p_actor_id AND m.role IN ('owner','admin')) THEN
    RAISE EXCEPTION 'trust-anchor administrator membership required' USING ERRCODE='42501';
  END IF;
  SELECT * INTO a FROM public.ada_trust_anchors
    WHERE tenant_id=p_tenant_id AND id=p_trust_anchor_id FOR UPDATE;
  IF NOT FOUND OR a.status<>'pending' OR a.proof_verified_at IS NULL THEN
    RAISE EXCEPTION 'only a proof-verified pending anchor can be approved' USING ERRCODE='22023';
  END IF;
  IF a.added_by=p_actor_id THEN RAISE EXCEPTION 'two-person rule: proposer cannot approve own anchor' USING ERRCODE='42501'; END IF;
  IF p_decision NOT IN ('approve','reject') OR p_decision_digest !~ '^[a-f0-9]{64}$'
     OR (p_evidence_digest IS NOT NULL AND p_evidence_digest !~ '^[a-f0-9]{64}$') THEN
    RAISE EXCEPTION 'invalid decision or approval digest' USING ERRCODE='22023';
  END IF;
  INSERT INTO public.ada_trust_anchor_approvals(
    tenant_id,trust_anchor_id,approver_id,decision,decision_digest,evidence_digest
  ) VALUES(p_tenant_id,p_trust_anchor_id,p_actor_id,p_decision,p_decision_digest,p_evidence_digest)
  RETURNING id INTO approval_id;
  RETURN approval_id;
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_consume_action_bundle(p_tenant_id uuid, p_actions jsonb, p_delegations jsonb, p_evidence jsonb DEFAULT '[]'::jsonb, p_verification jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
declare
  action_item jsonb;
  delegation_item jsonb;
  current_calls bigint;
  current_spend numeric(24,0);
  current_currency text;
  next_calls bigint;
  next_spend numeric(24,0);
  amount numeric(24,0);
  action_count integer := 0;
  evidence_item jsonb;
  last_action_digest text;
  expected_previous_digest text;
  agent_subject text;
  terminal_delegation_digest text;
  accepted_at timestamptz := now();
begin
  if coalesce(jsonb_typeof(p_actions), 'null') <> 'array' or jsonb_array_length(p_actions) = 0
     or coalesce(jsonb_typeof(p_delegations), 'null') <> 'array' or jsonb_array_length(p_delegations) = 0
     or coalesce(jsonb_typeof(p_evidence), 'null') <> 'array' then
    raise exception 'actions and delegations must be non-empty JSON arrays and evidence must be an array';
  end if;

  for evidence_item in select value from jsonb_array_elements(p_evidence) loop
    insert into public.ada_attestation_objects(
      tenant_id, object_kind, object_digest, jti, issuer, subject,
      issued_at, expires_at, compact_jws, claims, received_at
    ) values (
      p_tenant_id,
      evidence_item->>'object_kind',
      evidence_item->>'object_digest',
      evidence_item->>'jti',
      evidence_item->>'issuer',
      nullif(evidence_item->>'subject',''),
      nullif(evidence_item->>'issued_at','')::timestamptz,
      nullif(evidence_item->>'expires_at','')::timestamptz,
      evidence_item->>'compact_jws',
      evidence_item->'claims',
      accepted_at
    ) on conflict (tenant_id, object_kind, object_digest) do nothing;
  end loop;

  for action_item in select value from jsonb_array_elements(p_actions) loop
    if coalesce(action_item->>'jti','') = '' or coalesce(action_item->>'action_digest','') = ''
       or coalesce(action_item->>'agent_id','') = '' or coalesce(action_item->>'delegation_digest','') = '' then
      raise exception 'action jti, digest, agent, and delegation digest are required';
    end if;
    agent_subject := action_item->>'agent_id';
    terminal_delegation_digest := action_item->>'delegation_digest';
    perform pg_advisory_xact_lock(hashtextextended(p_tenant_id::text || '|' || agent_subject || '|' || terminal_delegation_digest, 0));
    select action_digest into last_action_digest
      from public.ada_accepted_actions
      where tenant_id = p_tenant_id and agent_id = agent_subject
        and delegation_digest = terminal_delegation_digest
      order by sequence_id desc limit 1 for update;
    expected_previous_digest := last_action_digest;
    if action_item->>'previous_action_digest' is distinct from expected_previous_digest then
      raise exception 'action receipt does not extend durable accepted-action chain head';
    end if;
    insert into public.ada_accepted_actions(
      tenant_id, action_jti, action_digest, agent_id, delegation_digest,
      previous_action_digest, accepted_at
    ) values (
      p_tenant_id, action_item->>'jti', action_item->>'action_digest', agent_subject,
      terminal_delegation_digest, expected_previous_digest, accepted_at
    );

    amount := coalesce(nullif(action_item->>'amount_minor','')::numeric, 0);
    if amount < 0 then raise exception 'negative action amount is invalid'; end if;

    for delegation_item in select value from jsonb_array_elements(p_delegations) loop
      insert into public.ada_delegation_usage(tenant_id, delegation_digest, calls, spend_minor, currency, updated_at)
      values (p_tenant_id, delegation_item->>'delegation_digest', 0, 0, delegation_item->>'currency', accepted_at)
      on conflict (tenant_id, delegation_digest) do nothing;
      select calls, spend_minor, currency into current_calls, current_spend, current_currency
        from public.ada_delegation_usage
        where tenant_id = p_tenant_id and delegation_digest = delegation_item->>'delegation_digest'
        for update;
      next_calls := current_calls + 1;
      next_spend := current_spend + amount;
      if delegation_item ? 'max_calls' and delegation_item->>'max_calls' is not null
        and next_calls > (delegation_item->>'max_calls')::bigint then
        raise exception 'durable delegation max_calls ceiling exceeded';
      end if;
      if delegation_item ? 'max_spend_minor' and delegation_item->>'max_spend_minor' is not null then
        if action_item->>'currency' is distinct from delegation_item->>'currency' then
          raise exception 'durable delegation spend currency mismatch';
        end if;
        if amount > 0 and current_spend > 0 and current_currency is distinct from action_item->>'currency' then
          raise exception 'durable delegation usage currency mismatch';
        end if;
        if next_spend > (delegation_item->>'max_spend_minor')::numeric then
          raise exception 'durable delegation max_spend_minor ceiling exceeded';
        end if;
      end if;
      update public.ada_delegation_usage set
        calls = next_calls,
        spend_minor = next_spend,
        currency = coalesce(currency, delegation_item->>'currency'),
        updated_at = accepted_at
      where tenant_id = p_tenant_id and delegation_digest = delegation_item->>'delegation_digest';
    end loop;
    action_count := action_count + 1;
  end loop;

  if p_verification is not null and p_verification <> '{}'::jsonb then
    if jsonb_typeof(p_verification) <> 'object'
       or coalesce(p_verification->>'bundle_digest','') = ''
       or coalesce(p_verification->>'profile_version','') = ''
       or coalesce(p_verification->>'trust_policy_version','') = ''
       or coalesce(p_verification->>'result_digest','') = ''
       or jsonb_typeof(p_verification->'result_json') <> 'object' then
      raise exception 'verification record is incomplete';
    end if;
    insert into public.ada_verification_results(
      tenant_id, bundle_digest, profile_version, trust_policy_version,
      result_digest, result_json, verified_at
    ) values (
      p_tenant_id, p_verification->>'bundle_digest', p_verification->>'profile_version',
      p_verification->>'trust_policy_version', p_verification->>'result_digest',
      p_verification->'result_json', accepted_at
    );
  end if;

  return jsonb_build_object('accepted_actions', action_count, 'delegation_nodes_accounted', jsonb_array_length(p_delegations));
exception
  when unique_violation then
    raise exception 'replay detected: action receipt was already accepted' using errcode = '23505';
end;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_consume_action_bundle_v2(p_tenant_id uuid, p_nonce text, p_nonce_expires_at timestamp with time zone, p_actions jsonb, p_delegations jsonb, p_evidence jsonb DEFAULT '[]'::jsonb, p_verification jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE
  action_item jsonb; delegation_item jsonb; evidence_item jsonb; lock_item record;
  current_calls bigint; current_spend numeric(24,0); current_currency text;
  current_max_calls bigint; current_max_spend numeric(24,0);
  next_calls bigint; next_spend numeric(24,0); amount numeric(24,0);
  action_count integer := 0; last_action_digest text;
  agent_subject text; terminal_delegation_digest text;
  accepted_at timestamptz := clock_timestamp();
BEGIN
  IF p_tenant_id IS NULL OR coalesce(length(p_nonce),0) < 16 OR length(p_nonce) > 256
     OR p_nonce_expires_at IS NULL OR p_nonce_expires_at <= accepted_at
     OR p_nonce_expires_at > accepted_at + interval '10 minutes' THEN
    RAISE EXCEPTION 'tenant and a valid one-time nonce with <=10 minute lifetime are required' USING ERRCODE='22023';
  END IF;
  IF coalesce(jsonb_typeof(p_actions),'null') <> 'array' OR jsonb_array_length(p_actions)=0
     OR coalesce(jsonb_typeof(p_delegations),'null') <> 'array' OR jsonb_array_length(p_delegations)=0
     OR coalesce(jsonb_typeof(p_evidence),'null') <> 'array' THEN
    RAISE EXCEPTION 'actions and delegations must be non-empty arrays; evidence must be an array' USING ERRCODE='22023';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_delegations) d(value)
    WHERE jsonb_typeof(value)<>'object' OR coalesce(value->>'delegation_digest','')=''
      OR (value ? 'max_calls' AND value->>'max_calls' IS NOT NULL AND (value->>'max_calls') !~ '^[1-9][0-9]*$')
      OR (value ? 'max_spend_minor' AND value->>'max_spend_minor' IS NOT NULL AND (value->>'max_spend_minor') !~ '^(0|[1-9][0-9]*)$')
      OR (value->>'currency' IS NOT NULL AND (value->>'currency') !~ '^[A-Z]{3}$')) THEN
    RAISE EXCEPTION 'delegation digest, ceilings, or currency are malformed' USING ERRCODE='22023';
  END IF;
  IF EXISTS (SELECT value->>'delegation_digest' FROM jsonb_array_elements(p_delegations) d(value)
    GROUP BY value->>'delegation_digest' HAVING count(*)>1) THEN
    RAISE EXCEPTION 'delegation list contains duplicate digests' USING ERRCODE='22023';
  END IF;

  INSERT INTO public.ada_request_nonces(tenant_id,nonce,expires_at) VALUES(p_tenant_id,p_nonce,p_nonce_expires_at);

  FOR lock_item IN SELECT DISTINCT value->>'agent_id' AS agent_id,
      value->>'delegation_digest' AS delegation_digest
    FROM jsonb_array_elements(p_actions) a(value) ORDER BY 1,2 LOOP
    IF coalesce(lock_item.agent_id,'')='' OR coalesce(lock_item.delegation_digest,'')='' THEN
      RAISE EXCEPTION 'action agent and delegation identifiers are required' USING ERRCODE='22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id::text||'|'||lock_item.agent_id||'|'||lock_item.delegation_digest,0));
  END LOOP;

  FOR delegation_item IN SELECT value FROM jsonb_array_elements(p_delegations) d(value)
    ORDER BY value->>'delegation_digest' LOOP
    INSERT INTO public.ada_delegation_usage(tenant_id,delegation_digest,calls,spend_minor,currency,updated_at,max_calls,max_spend_minor)
    VALUES(p_tenant_id,delegation_item->>'delegation_digest',0,0,delegation_item->>'currency',accepted_at,
      nullif(delegation_item->>'max_calls','')::bigint,nullif(delegation_item->>'max_spend_minor','')::numeric)
    ON CONFLICT(tenant_id,delegation_digest) DO NOTHING;
    SELECT calls,spend_minor,currency,max_calls,max_spend_minor
      INTO current_calls,current_spend,current_currency,current_max_calls,current_max_spend
    FROM public.ada_delegation_usage WHERE tenant_id=p_tenant_id
      AND delegation_digest=delegation_item->>'delegation_digest' FOR UPDATE;
    IF current_max_calls IS DISTINCT FROM nullif(delegation_item->>'max_calls','')::bigint
       OR current_max_spend IS DISTINCT FROM nullif(delegation_item->>'max_spend_minor','')::numeric THEN
      RAISE EXCEPTION 'signed delegation ceilings do not match the immutable ledger record' USING ERRCODE='P0001';
    END IF;
    IF current_currency IS NOT NULL AND delegation_item->>'currency' IS NOT NULL
       AND current_currency IS DISTINCT FROM delegation_item->>'currency' THEN
      RAISE EXCEPTION 'delegation usage currency is immutable once established' USING ERRCODE='P0001';
    END IF;
  END LOOP;

  FOR evidence_item IN SELECT value FROM jsonb_array_elements(p_evidence) e(value) LOOP
    IF jsonb_typeof(evidence_item)<>'object' OR coalesce(evidence_item->>'object_kind','')=''
       OR coalesce(evidence_item->>'object_digest','')='' OR coalesce(evidence_item->>'compact_jws','')=''
       OR jsonb_typeof(evidence_item->'claims')<>'object' THEN
      RAISE EXCEPTION 'attestation evidence item is incomplete' USING ERRCODE='22023';
    END IF;
    INSERT INTO public.ada_attestation_objects(tenant_id,object_kind,object_digest,jti,issuer,subject,issued_at,expires_at,compact_jws,claims,received_at)
    VALUES(p_tenant_id,evidence_item->>'object_kind',evidence_item->>'object_digest',evidence_item->>'jti',
      evidence_item->>'issuer',nullif(evidence_item->>'subject',''),nullif(evidence_item->>'issued_at','')::timestamptz,
      nullif(evidence_item->>'expires_at','')::timestamptz,evidence_item->>'compact_jws',evidence_item->'claims',accepted_at)
    ON CONFLICT(tenant_id,object_kind,object_digest) DO NOTHING;
  END LOOP;

  FOR action_item IN SELECT value FROM jsonb_array_elements(p_actions) a(value) LOOP
    IF jsonb_typeof(action_item)<>'object' OR coalesce(action_item->>'jti','')=''
       OR coalesce(action_item->>'action_digest','')='' OR coalesce(action_item->>'agent_id','')=''
       OR coalesce(action_item->>'delegation_digest','')='' THEN
      RAISE EXCEPTION 'action JTI, digest, agent and terminal delegation are required' USING ERRCODE='22023';
    END IF;
    IF NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_delegations) d(value)
      WHERE value->>'delegation_digest'=action_item->>'delegation_digest') THEN
      RAISE EXCEPTION 'action terminal delegation is absent from the verified delegation chain' USING ERRCODE='22023';
    END IF;
    amount := coalesce(nullif(action_item->>'amount_minor','')::numeric,0);
    IF amount<0 OR (amount>0 AND coalesce(action_item->>'currency','') !~ '^[A-Z]{3}$') THEN
      RAISE EXCEPTION 'action amount or currency is invalid' USING ERRCODE='22023';
    END IF;
    agent_subject:=action_item->>'agent_id'; terminal_delegation_digest:=action_item->>'delegation_digest';
    SELECT action_digest INTO last_action_digest FROM public.ada_accepted_actions
      WHERE tenant_id=p_tenant_id AND agent_id=agent_subject AND delegation_digest=terminal_delegation_digest
      ORDER BY sequence_id DESC LIMIT 1 FOR UPDATE;
    IF action_item->>'previous_action_digest' IS DISTINCT FROM last_action_digest THEN
      RAISE EXCEPTION 'action receipt does not extend durable accepted-action chain head' USING ERRCODE='P0001';
    END IF;
    INSERT INTO public.ada_accepted_actions(tenant_id,action_jti,action_digest,agent_id,delegation_digest,previous_action_digest,accepted_at)
    VALUES(p_tenant_id,action_item->>'jti',action_item->>'action_digest',agent_subject,terminal_delegation_digest,last_action_digest,accepted_at);

    FOR delegation_item IN SELECT value FROM jsonb_array_elements(p_delegations) d(value)
      ORDER BY value->>'delegation_digest' LOOP
      SELECT calls,spend_minor,currency,max_calls,max_spend_minor
        INTO current_calls,current_spend,current_currency,current_max_calls,current_max_spend
      FROM public.ada_delegation_usage WHERE tenant_id=p_tenant_id
        AND delegation_digest=delegation_item->>'delegation_digest' FOR UPDATE;
      next_calls:=current_calls+1; next_spend:=current_spend+amount;
      IF current_max_calls IS NOT NULL AND next_calls>current_max_calls THEN
        RAISE EXCEPTION 'durable delegation max_calls ceiling exceeded' USING ERRCODE='P0001';
      END IF;
      IF amount>0 AND action_item->>'currency' IS DISTINCT FROM delegation_item->>'currency' THEN
        RAISE EXCEPTION 'delegation action currency mismatch' USING ERRCODE='P0001';
      END IF;
      IF current_max_spend IS NOT NULL THEN
        IF amount>0 AND current_currency IS NOT NULL AND current_currency IS DISTINCT FROM action_item->>'currency' THEN
          RAISE EXCEPTION 'durable delegation usage currency mismatch' USING ERRCODE='P0001';
        END IF;
        IF next_spend>current_max_spend THEN
          RAISE EXCEPTION 'durable delegation max_spend_minor ceiling exceeded' USING ERRCODE='P0001';
        END IF;
      END IF;
      UPDATE public.ada_delegation_usage SET calls=next_calls,spend_minor=next_spend,
        currency=coalesce(currency,delegation_item->>'currency'),updated_at=accepted_at
      WHERE tenant_id=p_tenant_id AND delegation_digest=delegation_item->>'delegation_digest';
    END LOOP;
    action_count:=action_count+1;
  END LOOP;

  IF p_verification IS NOT NULL AND p_verification<>'{}'::jsonb THEN
    IF jsonb_typeof(p_verification)<>'object' OR coalesce(p_verification->>'bundle_digest','')=''
       OR coalesce(p_verification->>'profile_version','')='' OR coalesce(p_verification->>'trust_policy_version','')=''
       OR coalesce(p_verification->>'result_digest','')='' OR jsonb_typeof(p_verification->'result_json')<>'object' THEN
      RAISE EXCEPTION 'verification record is incomplete' USING ERRCODE='22023';
    END IF;
    INSERT INTO public.ada_verification_results(tenant_id,bundle_digest,profile_version,trust_policy_version,result_digest,result_json,verified_at)
    VALUES(p_tenant_id,p_verification->>'bundle_digest',p_verification->>'profile_version',p_verification->>'trust_policy_version',
      p_verification->>'result_digest',p_verification->'result_json',accepted_at);
  END IF;
  RETURN jsonb_build_object('accepted_actions',action_count,'delegation_nodes_accounted',jsonb_array_length(p_delegations),
    'nonce_consumed',true,'committed_at',accepted_at);
EXCEPTION WHEN unique_violation THEN
  RAISE EXCEPTION 'replay detected: nonce, action receipt, or attestation identifier was already accepted' USING ERRCODE='23505';
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_create_tenant(p_display_name text, p_user_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
declare
  tenant_uuid uuid;
begin
  if p_user_id is null or length(btrim(coalesce(p_display_name,''))) not between 1 and 160 then
    raise exception 'valid user and tenant display name are required';
  end if;
  insert into public.ada_tenants(display_name, created_by)
  values (btrim(p_display_name), p_user_id)
  returning id into tenant_uuid;
  insert into public.ada_tenant_memberships(tenant_id, user_id, role)
  values (tenant_uuid, p_user_id, 'owner');
  return tenant_uuid;
end;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_emit_trust_anchor_event()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE ev_type text; actor uuid; payload jsonb; target_anchor_id uuid;
BEGIN
  IF TG_TABLE_NAME='ada_trust_anchors' THEN
    target_anchor_id:=NEW.id;
    IF TG_OP='INSERT' THEN
      ev_type:='anchor_proposed'; actor:=NEW.added_by;
      payload:=jsonb_build_object('key_id',NEW.key_id,'key_type',NEW.key_type,
        'subject',NEW.subject,'jwk_thumbprint',NEW.jwk_thumbprint,'rotation_from',NEW.rotation_from);
    ELSE
      actor:=NEW.last_changed_by;
      IF OLD.status IS DISTINCT FROM NEW.status THEN
        IF NEW.status='active' THEN ev_type:='anchor_activated';
        ELSIF NEW.status='retiring' THEN ev_type:='anchor_rotated_out';
        ELSIF NEW.status='suspended' THEN ev_type:='anchor_suspended';
        ELSIF NEW.status='revoked' THEN ev_type:='anchor_revoked';
        END IF;
      ELSIF OLD.proof_verified_at IS NULL AND NEW.proof_verified_at IS NOT NULL THEN
        ev_type:='proof_verified';
      END IF;
      payload:=jsonb_build_object('key_id',NEW.key_id,'status',NEW.status,
        'valid_from',NEW.valid_from,'valid_until',NEW.valid_until,
        'proof_verified_at',NEW.proof_verified_at,'rotation_from',NEW.rotation_from);
    END IF;
  ELSIF TG_TABLE_NAME='ada_trust_anchor_challenges' THEN
    target_anchor_id:=NEW.trust_anchor_id;
    ev_type:='challenge_issued'; actor:=NEW.issued_by;
    payload:=jsonb_build_object('challenge_id',NEW.id,'message_digest',NEW.message_digest,'expires_at',NEW.expires_at);
  ELSIF TG_TABLE_NAME='ada_trust_anchor_approvals' THEN
    target_anchor_id:=NEW.trust_anchor_id;
    ev_type:='approval_recorded'; actor:=NEW.approver_id;
    payload:=jsonb_build_object('decision',NEW.decision,'decision_digest',NEW.decision_digest,'evidence_digest',NEW.evidence_digest);
  ELSE
    RETURN NEW;
  END IF;
  IF ev_type IS NOT NULL THEN
    INSERT INTO public.ada_trust_anchor_events(
      tenant_id,trust_anchor_id,actor_user_id,event_type,event_payload,event_hash
    ) VALUES (NEW.tenant_id,target_anchor_id,actor,ev_type,payload,repeat('0',64));
  END IF;
  RETURN NEW;
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_guard_delegation_usage_update()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public'
AS $function$
BEGIN
    IF NEW.max_calls IS DISTINCT FROM OLD.max_calls
       OR NEW.max_spend_minor IS DISTINCT FROM OLD.max_spend_minor THEN
        RAISE EXCEPTION 'signed ADA delegation budget ceilings are immutable'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.currency IS NOT NULL AND NEW.currency IS DISTINCT FROM OLD.currency THEN
        RAISE EXCEPTION 'ADA delegation usage currency is immutable once established'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.calls <> OLD.calls + 1 THEN
        RAISE EXCEPTION 'ADA delegation call count must advance by exactly one'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.spend_minor < OLD.spend_minor THEN
        RAISE EXCEPTION 'ADA delegation spend counter cannot decrease'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_guard_trust_anchor_challenge_update()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
BEGIN
  IF OLD.used_at IS NOT NULL OR NEW.used_at IS NULL
     OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.trust_anchor_id IS DISTINCT FROM OLD.trust_anchor_id
     OR NEW.issued_by IS DISTINCT FROM OLD.issued_by
     OR NEW.challenge_message IS DISTINCT FROM OLD.challenge_message
     OR NEW.message_digest IS DISTINCT FROM OLD.message_digest
     OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'challenge records are immutable except for one-time consumption' USING ERRCODE='55000';
  END IF;
  RETURN NEW;
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_guard_trust_anchor_update()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.key_id IS DISTINCT FROM OLD.key_id
     OR NEW.key_type IS DISTINCT FROM OLD.key_type
     OR NEW.subject IS DISTINCT FROM OLD.subject
     OR NEW.public_jwk IS DISTINCT FROM OLD.public_jwk
     OR NEW.added_by IS DISTINCT FROM OLD.added_by
     OR NEW.added_at IS DISTINCT FROM OLD.added_at
     OR NEW.jwk_thumbprint IS DISTINCT FROM OLD.jwk_thumbprint
     OR NEW.rotation_from IS DISTINCT FROM OLD.rotation_from THEN
    RAISE EXCEPTION 'trust-anchor identity and public-key material are immutable' USING ERRCODE='55000';
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
    (OLD.status='pending' AND NEW.status IN ('active','suspended','revoked')) OR
    (OLD.status='active' AND NEW.status IN ('retiring','suspended','revoked')) OR
    (OLD.status='retiring' AND NEW.status IN ('suspended','revoked')) OR
    (OLD.status='suspended' AND NEW.status='revoked')
  ) THEN
    RAISE EXCEPTION 'invalid trust-anchor status transition: % -> %',OLD.status,NEW.status USING ERRCODE='23514';
  END IF;
  IF OLD.proof_verified_at IS NOT NULL AND NEW.proof_verified_at IS DISTINCT FROM OLD.proof_verified_at THEN
    RAISE EXCEPTION 'proof-of-possession timestamp is immutable' USING ERRCODE='55000';
  END IF;
  IF OLD.activated_at IS NOT NULL AND
     (NEW.activated_at IS DISTINCT FROM OLD.activated_at OR NEW.activated_by IS DISTINCT FROM OLD.activated_by) THEN
    RAISE EXCEPTION 'activation evidence is immutable' USING ERRCODE='55000';
  END IF;
  IF OLD.valid_from IS NOT NULL AND NEW.valid_from IS DISTINCT FROM OLD.valid_from THEN
    RAISE EXCEPTION 'trust-anchor valid_from is immutable after activation' USING ERRCODE='55000';
  END IF;
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    RAISE EXCEPTION 'revocation timestamp is immutable' USING ERRCODE='55000';
  END IF;
  IF OLD.valid_until IS NOT NULL AND NEW.valid_until IS DISTINCT FROM OLD.valid_until
     AND (NEW.valid_until IS NULL OR NEW.valid_until>OLD.valid_until) THEN
    RAISE EXCEPTION 'trust-anchor validity may be shortened but never extended' USING ERRCODE='23514';
  END IF;
  IF NEW.status='active' AND OLD.status='pending'
     AND (NEW.valid_from IS NULL OR NEW.activated_at IS NULL OR NEW.activated_by IS NULL) THEN
    RAISE EXCEPTION 'activation requires valid_from, activated_at and activated_by' USING ERRCODE='23514';
  END IF;
  IF NEW.status='revoked' AND NEW.revoked_at IS NULL THEN
    RAISE EXCEPTION 'revocation requires an effective timestamp' USING ERRCODE='23514';
  END IF;
  IF NEW.last_changed_by IS NULL THEN
    RAISE EXCEPTION 'trust-anchor state changes require an accountable actor' USING ERRCODE='23502';
  END IF;
  RETURN NEW;
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_hash_trust_anchor_event()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'extensions'
AS $function$
DECLARE prev text; payload jsonb; next_hash text;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||'|ada-trust-anchor-events',0));
  SELECT event_hash INTO prev FROM public.ada_trust_anchor_events
    WHERE tenant_id=NEW.tenant_id ORDER BY id DESC LIMIT 1;
  NEW.previous_event_hash:=prev;
  payload:=jsonb_build_object(
    'tenant_id',NEW.tenant_id,'trust_anchor_id',NEW.trust_anchor_id,
    'actor_user_id',NEW.actor_user_id,'event_type',NEW.event_type,
    'event_payload',NEW.event_payload,'occurred_at',NEW.occurred_at
  );
  next_hash:=encode(extensions.digest(convert_to(coalesce(prev,'')||'|'||payload::text,'UTF8'),'sha256'),'hex');
  NEW.event_hash:=next_hash;
  RETURN NEW;
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_issue_trust_anchor_challenge(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'extensions', 'pg_temp'
AS $function$
DECLARE a public.ada_trust_anchors%rowtype; challenge_id uuid:=gen_random_uuid();
  nonce_hex text; msg text; digest_hex text; expires timestamptz:=clock_timestamp()+interval '10 minutes';
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.ada_tenant_memberships m
    WHERE m.tenant_id=p_tenant_id AND m.user_id=p_actor_id AND m.role IN ('owner','admin')) THEN
    RAISE EXCEPTION 'trust-anchor administrator membership required' USING ERRCODE='42501';
  END IF;
  SELECT * INTO a FROM public.ada_trust_anchors
    WHERE tenant_id=p_tenant_id AND id=p_trust_anchor_id FOR UPDATE;
  IF NOT FOUND OR a.status<>'pending' OR a.added_by IS DISTINCT FROM p_actor_id THEN
    RAISE EXCEPTION 'only the pending anchor proposer may request its proof challenge' USING ERRCODE='42501';
  END IF;
  IF a.jwk_thumbprint IS NULL THEN RAISE EXCEPTION 'anchor JWK thumbprint is missing'; END IF;
  nonce_hex:=encode(extensions.gen_random_bytes(32),'hex');
  msg:='ada-key-possession-v1'||E'\n'||p_tenant_id::text||E'\n'||p_trust_anchor_id::text||
    E'\n'||a.key_id||E'\n'||a.jwk_thumbprint||E'\n'||challenge_id::text||E'\n'||nonce_hex;
  digest_hex:=encode(extensions.digest(convert_to(msg,'UTF8'),'sha256'),'hex');
  INSERT INTO public.ada_trust_anchor_challenges(
    id,tenant_id,trust_anchor_id,issued_by,challenge_message,message_digest,expires_at
  ) VALUES(challenge_id,p_tenant_id,p_trust_anchor_id,p_actor_id,msg,digest_hex,expires);
  RETURN jsonb_build_object('challenge_id',challenge_id,'message',msg,
    'message_digest',digest_hex,'expires_at',expires,'algorithm','EdDSA');
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_propose_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_key_id text, p_key_type text, p_subject text, p_public_jwk jsonb, p_valid_until timestamp with time zone DEFAULT NULL::timestamp with time zone, p_rotation_from uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'extensions', 'pg_temp'
AS $function$
DECLARE anchor_id uuid:=gen_random_uuid(); thumb text; old_anchor public.ada_trust_anchors%rowtype;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.ada_tenant_memberships m
    WHERE m.tenant_id=p_tenant_id AND m.user_id=p_actor_id AND m.role IN ('owner','admin')) THEN
    RAISE EXCEPTION 'trust-anchor administrator membership required' USING ERRCODE='42501';
  END IF;
  IF coalesce(length(p_key_id),0) NOT BETWEEN 2 AND 512 OR p_key_id ~ E'[\n\r]'
     OR coalesce(length(p_subject),0) NOT BETWEEN 1 AND 512 OR p_subject ~ E'[\n\r]'
     OR p_public_jwk IS NULL OR jsonb_typeof(p_public_jwk)<>'object'
     OR p_public_jwk->>'kty'<>'OKP' OR p_public_jwk->>'crv'<>'Ed25519'
     OR p_public_jwk->>'alg'<>'EdDSA' OR p_public_jwk->>'kid' IS DISTINCT FROM p_key_id
     OR coalesce(p_public_jwk->>'x','') !~ '^[A-Za-z0-9_-]{43}$'
     OR p_public_jwk ?| ARRAY['d','p','q','dp','dq','qi','oth']
     OR octet_length(decode(translate(p_public_jwk->>'x','-_','+/')||'=','base64'))<>32
     OR (p_valid_until IS NOT NULL AND p_valid_until<=clock_timestamp()) THEN
    RAISE EXCEPTION 'expected a public Ed25519 OKP JWK with matching kid and valid expiration' USING ERRCODE='22023';
  END IF;
  thumb:=translate(rtrim(encode(extensions.digest(convert_to(
    format('{"crv":"Ed25519","kty":"OKP","x":"%s"}',p_public_jwk->>'x'),'UTF8'),'sha256'),'base64'),'='),'+/','-_');
  IF p_rotation_from IS NOT NULL THEN
    SELECT * INTO old_anchor FROM public.ada_trust_anchors
      WHERE tenant_id=p_tenant_id AND id=p_rotation_from FOR UPDATE;
    IF NOT FOUND OR old_anchor.status<>'active' OR old_anchor.key_type<>p_key_type
       OR old_anchor.subject<>p_subject THEN
      RAISE EXCEPTION 'rotation source must be an active anchor for the same subject and key type' USING ERRCODE='22023';
    END IF;
    IF EXISTS (SELECT 1 FROM public.ada_trust_anchors x
      WHERE x.tenant_id=p_tenant_id AND x.rotation_from=p_rotation_from
        AND x.status IN ('pending','active','retiring')) THEN
      RAISE EXCEPTION 'another rotation is already pending or active for this anchor' USING ERRCODE='23505';
    END IF;
  END IF;
  INSERT INTO public.ada_trust_anchors(
    id,tenant_id,key_id,key_type,subject,public_jwk,added_by,valid_from,valid_until,status,
    jwk_thumbprint,rotation_from,last_changed_by
  ) VALUES(anchor_id,p_tenant_id,p_key_id,p_key_type,p_subject,p_public_jwk,p_actor_id,
    NULL,p_valid_until,'pending',thumb,p_rotation_from,p_actor_id);
  RETURN anchor_id;
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_record_trust_anchor_proof(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_challenge_id uuid, p_message_digest text, p_signature_b64url text)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE a public.ada_trust_anchors%rowtype; c public.ada_trust_anchor_challenges%rowtype; proof_id uuid:=gen_random_uuid();
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.ada_tenant_memberships m
    WHERE m.tenant_id=p_tenant_id AND m.user_id=p_actor_id AND m.role IN ('owner','admin')) THEN
    RAISE EXCEPTION 'trust-anchor administrator membership required' USING ERRCODE='42501';
  END IF;
  SELECT * INTO a FROM public.ada_trust_anchors
    WHERE tenant_id=p_tenant_id AND id=p_trust_anchor_id FOR UPDATE;
  IF NOT FOUND OR a.status<>'pending' OR a.added_by IS DISTINCT FROM p_actor_id OR a.proof_verified_at IS NOT NULL THEN
    RAISE EXCEPTION 'anchor is not awaiting proof from this proposer' USING ERRCODE='42501';
  END IF;
  SELECT * INTO c FROM public.ada_trust_anchor_challenges
    WHERE tenant_id=p_tenant_id AND trust_anchor_id=p_trust_anchor_id AND id=p_challenge_id FOR UPDATE;
  IF NOT FOUND OR c.used_at IS NOT NULL OR c.expires_at<=clock_timestamp()
     OR c.message_digest IS DISTINCT FROM p_message_digest
     OR p_signature_b64url !~ '^[A-Za-z0-9_-]{86}$' THEN
    RAISE EXCEPTION 'challenge is invalid, expired, consumed, or proof is malformed' USING ERRCODE='22023';
  END IF;
  -- Cryptographic Ed25519 verification is performed by the trusted backend before this RPC.
  UPDATE public.ada_trust_anchor_challenges SET used_at=clock_timestamp() WHERE id=p_challenge_id;
  INSERT INTO public.ada_trust_anchor_proofs(
    tenant_id,trust_anchor_id,challenge_id,verified_by,signature_b64url,message_digest
  ) VALUES(p_tenant_id,p_trust_anchor_id,p_challenge_id,p_actor_id,p_signature_b64url,p_message_digest)
  RETURNING id INTO proof_id;
  UPDATE public.ada_trust_anchors SET proof_verified_at=clock_timestamp(),last_changed_by=p_actor_id
    WHERE id=p_trust_anchor_id;
  RETURN proof_id;
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_reject_immutable_ledger_mutation()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public'
AS $function$
BEGIN
    RAISE EXCEPTION 'ADA evidence table % is append-only; % is forbidden',
        TG_TABLE_NAME, TG_OP
        USING ERRCODE = '55000';
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_revoke_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_authority_anchor_id uuid, p_reason_code text, p_effective_at timestamp with time zone, p_revocation_jws text)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'extensions', 'pg_temp'
AS $function$
DECLARE a public.ada_trust_anchors%rowtype; authority public.ada_trust_anchors%rowtype;
  revocation_id uuid:=gen_random_uuid(); subject_digest text; ts timestamptz:=clock_timestamp();
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.ada_tenant_memberships m
    WHERE m.tenant_id=p_tenant_id AND m.user_id=p_actor_id AND m.role IN ('owner','admin')) THEN
    RAISE EXCEPTION 'trust-anchor administrator membership required' USING ERRCODE='42501';
  END IF;
  IF p_reason_code !~ '^[a-z0-9][a-z0-9._-]{1,63}$'
     OR p_effective_at IS NULL OR p_effective_at>ts
     OR coalesce(length(p_revocation_jws),0)<50 OR length(p_revocation_jws)>8192 THEN
    RAISE EXCEPTION 'revocation reason, effective time or signed revocation object is invalid' USING ERRCODE='22023';
  END IF;
  SELECT * INTO a FROM public.ada_trust_anchors
    WHERE tenant_id=p_tenant_id AND id=p_trust_anchor_id FOR UPDATE;
  IF a.id IS NULL OR a.status='revoked' OR a.jwk_thumbprint IS NULL THEN
    RAISE EXCEPTION 'target trust anchor not found, has no thumbprint, or is already revoked' USING ERRCODE='22023';
  END IF;
  SELECT * INTO authority FROM public.ada_trust_anchors
    WHERE tenant_id=p_tenant_id AND id=p_authority_anchor_id FOR SHARE;
  IF authority.id IS NULL OR authority.key_type<>'revocation_authority' OR authority.status<>'active'
     OR authority.valid_from IS NULL OR authority.valid_from>ts
     OR authority.valid_until IS NOT NULL AND authority.valid_until<=ts THEN
    RAISE EXCEPTION 'an active and currently valid revocation authority is required' USING ERRCODE='42501';
  END IF;
  subject_digest:='sha256:'||encode(extensions.digest(convert_to(a.jwk_thumbprint,'UTF8'),'sha256'),'hex');
  -- The backend must verify the JWS signature and claims against authority.public_jwk
  -- before invoking this function; the signed JWS is retained for offline verification.
  INSERT INTO public.ada_revocations(
    id,tenant_id,subject_type,subject_digest,authority_key_id,reason_code,effective_at,revocation_jws
  ) VALUES(revocation_id,p_tenant_id,'trust_anchor_key',subject_digest,authority.key_id,
    p_reason_code,p_effective_at,p_revocation_jws);
  UPDATE public.ada_trust_anchors SET status='revoked',revoked_at=p_effective_at,last_changed_by=p_actor_id
    WHERE id=p_trust_anchor_id;
  RETURN revocation_id;
END;
$function$
;

CREATE OR REPLACE FUNCTION public.ada_suspend_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_reason_digest text)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE a public.ada_trust_anchors%rowtype;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.ada_tenant_memberships m
    WHERE m.tenant_id=p_tenant_id AND m.user_id=p_actor_id AND m.role IN ('owner','admin')) THEN
    RAISE EXCEPTION 'trust-anchor administrator membership required' USING ERRCODE='42501';
  END IF;
  IF p_reason_digest !~ '^[a-f0-9]{64}$' THEN RAISE EXCEPTION 'reason digest must be SHA-256' USING ERRCODE='22023'; END IF;
  SELECT * INTO a FROM public.ada_trust_anchors
    WHERE tenant_id=p_tenant_id AND id=p_trust_anchor_id FOR UPDATE;
  IF NOT FOUND OR a.status NOT IN ('active','retiring') THEN
    RAISE EXCEPTION 'only active or retiring anchors can be suspended' USING ERRCODE='22023';
  END IF;
  UPDATE public.ada_trust_anchors SET status='suspended',last_changed_by=p_actor_id WHERE id=p_trust_anchor_id;
END;
$function$
;

-- ADAE table triggers.
CREATE TRIGGER ada_accepted_actions_append_only BEFORE DELETE OR UPDATE ON ada_accepted_actions FOR EACH ROW EXECUTE FUNCTION ada_reject_immutable_ledger_mutation();
CREATE TRIGGER ada_attestation_objects_append_only BEFORE DELETE OR UPDATE ON ada_attestation_objects FOR EACH ROW EXECUTE FUNCTION ada_reject_immutable_ledger_mutation();
CREATE TRIGGER ada_audit_events_append_only BEFORE DELETE OR UPDATE ON ada_audit_events FOR EACH ROW EXECUTE FUNCTION ada_reject_immutable_ledger_mutation();
CREATE TRIGGER ada_delegation_usage_guard_update BEFORE UPDATE OF calls, spend_minor, currency, max_calls, max_spend_minor ON ada_delegation_usage FOR EACH ROW EXECUTE FUNCTION ada_guard_delegation_usage_update();
CREATE TRIGGER ada_request_nonces_append_only BEFORE DELETE OR UPDATE ON ada_request_nonces FOR EACH ROW EXECUTE FUNCTION ada_reject_immutable_ledger_mutation();
CREATE TRIGGER ada_revocations_append_only BEFORE DELETE OR UPDATE ON ada_revocations FOR EACH ROW EXECUTE FUNCTION ada_reject_immutable_ledger_mutation();
CREATE TRIGGER ada_trust_anchor_approvals_append_only BEFORE DELETE OR UPDATE ON ada_trust_anchor_approvals FOR EACH ROW EXECUTE FUNCTION ada_reject_immutable_ledger_mutation();
CREATE TRIGGER ada_trust_approvals_emit_event AFTER INSERT ON ada_trust_anchor_approvals FOR EACH ROW EXECUTE FUNCTION ada_emit_trust_anchor_event();
CREATE TRIGGER ada_trust_anchor_challenges_append_only BEFORE DELETE ON ada_trust_anchor_challenges FOR EACH ROW EXECUTE FUNCTION ada_reject_immutable_ledger_mutation();
CREATE TRIGGER ada_trust_anchor_challenges_guard_update BEFORE UPDATE ON ada_trust_anchor_challenges FOR EACH ROW EXECUTE FUNCTION ada_guard_trust_anchor_challenge_update();
CREATE TRIGGER ada_trust_challenges_emit_event AFTER INSERT ON ada_trust_anchor_challenges FOR EACH ROW EXECUTE FUNCTION ada_emit_trust_anchor_event();
CREATE TRIGGER ada_trust_anchor_events_append_only BEFORE DELETE OR UPDATE ON ada_trust_anchor_events FOR EACH ROW EXECUTE FUNCTION ada_reject_immutable_ledger_mutation();
CREATE TRIGGER ada_trust_anchor_events_hash BEFORE INSERT ON ada_trust_anchor_events FOR EACH ROW EXECUTE FUNCTION ada_hash_trust_anchor_event();
CREATE TRIGGER ada_trust_anchor_proofs_append_only BEFORE DELETE OR UPDATE ON ada_trust_anchor_proofs FOR EACH ROW EXECUTE FUNCTION ada_reject_immutable_ledger_mutation();
CREATE TRIGGER ada_trust_anchors_emit_event AFTER INSERT OR UPDATE ON ada_trust_anchors FOR EACH ROW EXECUTE FUNCTION ada_emit_trust_anchor_event();
CREATE TRIGGER ada_trust_anchors_guard_update BEFORE UPDATE ON ada_trust_anchors FOR EACH ROW EXECUTE FUNCTION ada_guard_trust_anchor_update();
CREATE TRIGGER ada_verification_audit_after_insert AFTER INSERT ON ada_verification_results FOR EACH ROW EXECUTE FUNCTION ada_append_verification_audit();
CREATE TRIGGER ada_verification_results_append_only BEFORE DELETE OR UPDATE ON ada_verification_results FOR EACH ROW EXECUTE FUNCTION ada_reject_immutable_ledger_mutation();

-- Explicit ADAE table, sequence and function ACLs captured from Supabase.
REVOKE ALL ON TABLE public.ada_accepted_actions FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_attestation_objects FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_audit_events FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_controller_metadata FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_controller_policies FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_delegation_usage FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_principal_policies FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_request_nonces FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_revocations FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_tenant_memberships FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_tenants FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_trust_anchor_approvals FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_trust_anchor_challenges FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_trust_anchor_events FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_trust_anchor_proofs FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_trust_anchors FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ada_verification_results FROM PUBLIC, anon, authenticated, service_role;
GRANT INSERT ON TABLE public.ada_accepted_actions TO service_role;
GRANT INSERT ON TABLE public.ada_attestation_objects TO service_role;
GRANT INSERT ON TABLE public.ada_audit_events TO service_role;
GRANT INSERT ON TABLE public.ada_controller_metadata TO service_role;
GRANT INSERT ON TABLE public.ada_controller_policies TO service_role;
GRANT INSERT ON TABLE public.ada_delegation_usage TO service_role;
GRANT INSERT ON TABLE public.ada_principal_policies TO service_role;
GRANT INSERT ON TABLE public.ada_request_nonces TO service_role;
GRANT INSERT ON TABLE public.ada_revocations TO service_role;
GRANT INSERT ON TABLE public.ada_tenant_memberships TO service_role;
GRANT INSERT ON TABLE public.ada_tenants TO service_role;
GRANT INSERT ON TABLE public.ada_trust_anchor_approvals TO service_role;
GRANT INSERT ON TABLE public.ada_trust_anchor_challenges TO service_role;
GRANT INSERT ON TABLE public.ada_trust_anchor_events TO service_role;
GRANT INSERT ON TABLE public.ada_trust_anchor_proofs TO service_role;
GRANT INSERT ON TABLE public.ada_trust_anchors TO service_role;
GRANT INSERT ON TABLE public.ada_verification_results TO service_role;
GRANT MAINTAIN ON TABLE public.ada_accepted_actions TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_attestation_objects TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_audit_events TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_controller_metadata TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_controller_policies TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_delegation_usage TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_principal_policies TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_request_nonces TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_revocations TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_tenant_memberships TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_tenants TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_trust_anchors TO authenticated;
GRANT MAINTAIN ON TABLE public.ada_verification_results TO authenticated;
GRANT SELECT ON TABLE public.ada_accepted_actions TO authenticated;
GRANT SELECT ON TABLE public.ada_accepted_actions TO service_role;
GRANT SELECT ON TABLE public.ada_attestation_objects TO authenticated;
GRANT SELECT ON TABLE public.ada_attestation_objects TO service_role;
GRANT SELECT ON TABLE public.ada_audit_events TO authenticated;
GRANT SELECT ON TABLE public.ada_audit_events TO service_role;
GRANT SELECT ON TABLE public.ada_controller_metadata TO authenticated;
GRANT SELECT ON TABLE public.ada_controller_metadata TO service_role;
GRANT SELECT ON TABLE public.ada_controller_policies TO authenticated;
GRANT SELECT ON TABLE public.ada_controller_policies TO service_role;
GRANT SELECT ON TABLE public.ada_delegation_usage TO authenticated;
GRANT SELECT ON TABLE public.ada_delegation_usage TO service_role;
GRANT SELECT ON TABLE public.ada_principal_policies TO authenticated;
GRANT SELECT ON TABLE public.ada_principal_policies TO service_role;
GRANT SELECT ON TABLE public.ada_request_nonces TO authenticated;
GRANT SELECT ON TABLE public.ada_request_nonces TO service_role;
GRANT SELECT ON TABLE public.ada_revocations TO authenticated;
GRANT SELECT ON TABLE public.ada_revocations TO service_role;
GRANT SELECT ON TABLE public.ada_tenant_memberships TO authenticated;
GRANT SELECT ON TABLE public.ada_tenant_memberships TO service_role;
GRANT SELECT ON TABLE public.ada_tenants TO authenticated;
GRANT SELECT ON TABLE public.ada_tenants TO service_role;
GRANT SELECT ON TABLE public.ada_trust_anchor_approvals TO authenticated;
GRANT SELECT ON TABLE public.ada_trust_anchor_approvals TO service_role;
GRANT SELECT ON TABLE public.ada_trust_anchor_challenges TO service_role;
GRANT SELECT ON TABLE public.ada_trust_anchor_events TO authenticated;
GRANT SELECT ON TABLE public.ada_trust_anchor_events TO service_role;
GRANT SELECT ON TABLE public.ada_trust_anchor_proofs TO authenticated;
GRANT SELECT ON TABLE public.ada_trust_anchor_proofs TO service_role;
GRANT SELECT ON TABLE public.ada_trust_anchors TO authenticated;
GRANT SELECT ON TABLE public.ada_trust_anchors TO service_role;
GRANT SELECT ON TABLE public.ada_verification_results TO authenticated;
GRANT SELECT ON TABLE public.ada_verification_results TO service_role;
GRANT UPDATE ON TABLE public.ada_controller_policies TO service_role;
GRANT UPDATE ON TABLE public.ada_delegation_usage TO service_role;
GRANT UPDATE ON TABLE public.ada_principal_policies TO service_role;
GRANT UPDATE ON TABLE public.ada_tenants TO service_role;
GRANT UPDATE ON TABLE public.ada_trust_anchor_challenges TO service_role;
GRANT UPDATE ON TABLE public.ada_trust_anchors TO service_role;
REVOKE ALL ON SEQUENCE public.ada_accepted_actions_sequence_id_seq FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON SEQUENCE public.ada_audit_events_id_seq FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON SEQUENCE public.ada_trust_anchor_events_id_seq FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON SEQUENCE public.ada_accepted_actions_sequence_id_seq TO anon;
GRANT SELECT ON SEQUENCE public.ada_accepted_actions_sequence_id_seq TO authenticated;
GRANT SELECT ON SEQUENCE public.ada_accepted_actions_sequence_id_seq TO service_role;
GRANT SELECT ON SEQUENCE public.ada_audit_events_id_seq TO anon;
GRANT SELECT ON SEQUENCE public.ada_audit_events_id_seq TO authenticated;
GRANT SELECT ON SEQUENCE public.ada_audit_events_id_seq TO service_role;
GRANT SELECT ON SEQUENCE public.ada_trust_anchor_events_id_seq TO anon;
GRANT SELECT ON SEQUENCE public.ada_trust_anchor_events_id_seq TO authenticated;
GRANT SELECT ON SEQUENCE public.ada_trust_anchor_events_id_seq TO service_role;
GRANT UPDATE ON SEQUENCE public.ada_accepted_actions_sequence_id_seq TO anon;
GRANT UPDATE ON SEQUENCE public.ada_accepted_actions_sequence_id_seq TO authenticated;
GRANT UPDATE ON SEQUENCE public.ada_accepted_actions_sequence_id_seq TO service_role;
GRANT UPDATE ON SEQUENCE public.ada_audit_events_id_seq TO anon;
GRANT UPDATE ON SEQUENCE public.ada_audit_events_id_seq TO authenticated;
GRANT UPDATE ON SEQUENCE public.ada_audit_events_id_seq TO service_role;
GRANT UPDATE ON SEQUENCE public.ada_trust_anchor_events_id_seq TO anon;
GRANT UPDATE ON SEQUENCE public.ada_trust_anchor_events_id_seq TO authenticated;
GRANT UPDATE ON SEQUENCE public.ada_trust_anchor_events_id_seq TO service_role;
GRANT USAGE ON SEQUENCE public.ada_accepted_actions_sequence_id_seq TO anon;
GRANT USAGE ON SEQUENCE public.ada_accepted_actions_sequence_id_seq TO authenticated;
GRANT USAGE ON SEQUENCE public.ada_accepted_actions_sequence_id_seq TO service_role;
GRANT USAGE ON SEQUENCE public.ada_audit_events_id_seq TO anon;
GRANT USAGE ON SEQUENCE public.ada_audit_events_id_seq TO authenticated;
GRANT USAGE ON SEQUENCE public.ada_audit_events_id_seq TO service_role;
GRANT USAGE ON SEQUENCE public.ada_trust_anchor_events_id_seq TO anon;
GRANT USAGE ON SEQUENCE public.ada_trust_anchor_events_id_seq TO authenticated;
GRANT USAGE ON SEQUENCE public.ada_trust_anchor_events_id_seq TO service_role;
REVOKE ALL ON FUNCTION public.ada_activate_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_overlap_seconds integer) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_append_verification_audit() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_approve_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_decision text, p_decision_digest text, p_evidence_digest text) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_consume_action_bundle(p_tenant_id uuid, p_actions jsonb, p_delegations jsonb, p_evidence jsonb, p_verification jsonb) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_consume_action_bundle_v2(p_tenant_id uuid, p_nonce text, p_nonce_expires_at timestamp with time zone, p_actions jsonb, p_delegations jsonb, p_evidence jsonb, p_verification jsonb) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_create_tenant(p_display_name text, p_user_id uuid) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_emit_trust_anchor_event() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_guard_delegation_usage_update() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_guard_trust_anchor_challenge_update() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_guard_trust_anchor_update() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_hash_trust_anchor_event() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_issue_trust_anchor_challenge(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_propose_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_key_id text, p_key_type text, p_subject text, p_public_jwk jsonb, p_valid_until timestamp with time zone, p_rotation_from uuid) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_record_trust_anchor_proof(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_challenge_id uuid, p_message_digest text, p_signature_b64url text) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_reject_immutable_ledger_mutation() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_revoke_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_authority_anchor_id uuid, p_reason_code text, p_effective_at timestamp with time zone, p_revocation_jws text) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ada_suspend_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_reason_digest text) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.ada_activate_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_overlap_seconds integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_append_verification_audit() TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_approve_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_decision text, p_decision_digest text, p_evidence_digest text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_consume_action_bundle_v2(p_tenant_id uuid, p_nonce text, p_nonce_expires_at timestamp with time zone, p_actions jsonb, p_delegations jsonb, p_evidence jsonb, p_verification jsonb) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_create_tenant(p_display_name text, p_user_id uuid) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_emit_trust_anchor_event() TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_guard_delegation_usage_update() TO anon;
GRANT EXECUTE ON FUNCTION public.ada_guard_delegation_usage_update() TO authenticated;
GRANT EXECUTE ON FUNCTION public.ada_guard_delegation_usage_update() TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_guard_trust_anchor_challenge_update() TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_guard_trust_anchor_update() TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_hash_trust_anchor_event() TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_issue_trust_anchor_challenge(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_propose_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_key_id text, p_key_type text, p_subject text, p_public_jwk jsonb, p_valid_until timestamp with time zone, p_rotation_from uuid) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_record_trust_anchor_proof(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_challenge_id uuid, p_message_digest text, p_signature_b64url text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_reject_immutable_ledger_mutation() TO anon;
GRANT EXECUTE ON FUNCTION public.ada_reject_immutable_ledger_mutation() TO authenticated;
GRANT EXECUTE ON FUNCTION public.ada_reject_immutable_ledger_mutation() TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_revoke_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_authority_anchor_id uuid, p_reason_code text, p_effective_at timestamp with time zone, p_revocation_jws text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_suspend_trust_anchor(p_tenant_id uuid, p_actor_id uuid, p_trust_anchor_id uuid, p_reason_digest text) TO service_role;
