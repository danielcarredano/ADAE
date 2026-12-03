-- ADAE hardening v1 / H2: close the legacy caller-trusting acceptance RPC.
--
-- ada_consume_action_bundle_v3 trusts caller-supplied delegation digests and
-- ceilings ("persist on first use"), which let any service_role caller
-- pre-register a victim digest with arbitrary ceilings. ADAE 0.18.0 accepts
-- only through ada_accept_action_v4 (signed envelopes, server-side derivation).
--
-- Rollout: deploy the 0.18.0 runtime first, then apply this migration. The
-- function is kept (not dropped) so the change is reversible with a GRANT.
REVOKE EXECUTE ON FUNCTION public.ada_consume_action_bundle_v3(uuid,text,timestamptz,jsonb,jsonb,text,jsonb,jsonb)
  FROM service_role;
REVOKE EXECUTE ON FUNCTION public.ada_consume_action_bundle_v3(uuid,text,timestamptz,jsonb,jsonb,text,jsonb,jsonb)
  FROM PUBLIC, anon, authenticated;
COMMENT ON FUNCTION public.ada_consume_action_bundle_v3(uuid,text,timestamptz,jsonb,jsonb,text,jsonb,jsonb)
  IS 'DEPRECATED (0.18.0): caller-trusting legacy acceptance; EXECUTE revoked. Use ada_accept_action_v4.';
