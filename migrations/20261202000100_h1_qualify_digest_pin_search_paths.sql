-- ADAE hardening v1 / H1: schema-qualify digest() and pin search_path.
--
-- Migration 202611300006 called an unqualified digest() from two SECURITY
-- DEFINER RPCs pinned to `search_path=pg_catalog,public`. On the Supabase
-- layout pgcrypto lives in schema `extensions`, so the RPCs failed with
-- "function digest(bytea, unknown) does not exist"; and any role able to
-- CREATE in `public` could have planted public.digest(bytea,text) and had it
-- executed with the function owner's privileges.
--
-- This migration is additive and idempotent:
--   * ada_claim_action_execution_v1 / ada_complete_action_execution_v1 are
--     replaced (same signatures, same grants) with search_path = pg_catalog,
--     pg_temp, pg_catalog.sha256() instead of pgcrypto, and fully qualified
--     object references. No extension is required any more.
--   * Trigger functions are pinned to search_path = pg_catalog, pg_temp.
--     (The live project already applied an equivalent
--     adae_pin_execution_trigger_search_paths; ALTER ... SET is idempotent.)
-- PostgreSQL 11+ provides pg_catalog.sha256(bytea).

-- The function holds the same tenant lock used by authorization and revocation.
-- Receipt context is immutable and re-read here at the actual tool-execution edge.
CREATE OR REPLACE FUNCTION public.ada_claim_action_execution_v1(
  p_tenant_id uuid,
  p_action_jti text,
  p_action_digest text,
  p_principal_subject text,
  p_oauth_client_id text,
  p_executor_id text,
  p_allowed_audiences text[],
  p_attempt_id uuid,
  p_claimed_at timestamptz,
  p_idempotency_key text,
  p_event_json jsonb,
  p_event_canonical text,
  p_event_digest text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  receipt public.ada_action_receipt_context%ROWTYPE;
  accepted public.ada_accepted_actions%ROWTYPE;
  epoch_count bigint;
  epoch_head bigint;
  event_count bigint;
  broken_links bigint;
  expected_idempotency text;
BEGIN
  IF p_tenant_id IS NULL OR coalesce(p_action_jti,'')='' OR
     coalesce(p_principal_subject,'')='' OR coalesce(p_oauth_client_id,'')='' OR
     coalesce(p_executor_id,'')='' OR p_attempt_id IS NULL OR p_claimed_at IS NULL OR
     coalesce(p_action_digest,'') !~ '^[0-9a-f]{64}$' OR
     coalesce(array_length(p_allowed_audiences,1),0)=0 THEN
    RAISE EXCEPTION 'execution claim identity is incomplete' USING ERRCODE='22023';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id::text || ':ada-revocation-epoch',0));

  SELECT * INTO accepted FROM public.ada_accepted_actions
   WHERE tenant_id=p_tenant_id AND action_jti=p_action_jti AND action_digest=p_action_digest;
  IF NOT FOUND OR accepted.agent_id IS DISTINCT FROM p_principal_subject THEN
    RAISE EXCEPTION 'accepted action receipt is missing or does not match the authenticated principal' USING ERRCODE='P0001';
  END IF;
  SELECT * INTO receipt FROM public.ada_action_receipt_context
   WHERE tenant_id=p_tenant_id AND action_jti=p_action_jti;
  IF NOT FOUND OR receipt.action_digest IS DISTINCT FROM p_action_digest OR
     receipt.action_record_json->>'action_digest' IS DISTINCT FROM p_action_digest OR
     receipt.action_record_json->>'principal_subject' IS DISTINCT FROM p_principal_subject OR
     receipt.action_record_json->>'oauth_client_id' IS DISTINCT FROM p_oauth_client_id OR
     NOT (receipt.action_record_json->>'audience'=ANY(p_allowed_audiences)) THEN
    RAISE EXCEPTION 'execution receipt context is missing or not bound to caller and executor' USING ERRCODE='P0001';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.ada_revocation_consumers c
    JOIN public.ada_revocation_consumer_keys k
      ON k.tenant_id=c.tenant_id AND k.consumer_id=c.consumer_id
    WHERE c.tenant_id=p_tenant_id AND c.consumer_id=p_executor_id AND c.status='active'
      AND k.status='active' AND k.valid_from<=clock_timestamp()
      AND (k.valid_until IS NULL OR k.valid_until>clock_timestamp())
  ) THEN
    RAISE EXCEPTION 'execution workload is not an active revocation consumer' USING ERRCODE='P0001';
  END IF;

  SELECT count(*)::bigint,coalesce(max(epoch),0)::bigint,
         count(*) FILTER (
           WHERE (epoch=1 AND previous_epoch_digest IS NOT NULL)
              OR (epoch>1 AND previous_epoch_digest IS DISTINCT FROM prior_digest)
         )::bigint
    INTO epoch_count,epoch_head,broken_links
  FROM (
    SELECT epoch,previous_epoch_digest,
           lag(event_digest) OVER (ORDER BY epoch) AS prior_digest
      FROM public.ada_revocation_epochs WHERE tenant_id=p_tenant_id
  ) epoch_chain;
  SELECT count(*)::bigint INTO event_count
    FROM public.ada_revocation_events WHERE tenant_id=p_tenant_id;
  IF epoch_count<>epoch_head OR event_count<>epoch_count OR broken_links<>0 THEN
    RAISE EXCEPTION 'revocation history is incomplete or inconsistent' USING ERRCODE='P0001';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.ada_revocation_events e
    LEFT JOIN public.ada_revocation_delivery_acks a
      ON a.tenant_id=e.tenant_id AND a.event_digest=e.event_digest
     AND a.consumer_id=p_executor_id
    WHERE e.tenant_id=p_tenant_id
      AND (a.id IS NULL OR a.consumer_epoch<>e.epoch)
  ) THEN
    RAISE EXCEPTION 'execution workload has not acknowledged the current revocation history' USING ERRCODE='P0001';
  END IF;
  IF EXISTS (
    SELECT 1
      FROM jsonb_array_elements_text(receipt.delegation_digests) d(value)
      JOIN public.ada_revocation_events e
        ON e.tenant_id=p_tenant_id AND e.revoked_digest=d.value
     WHERE e.effective_at<=clock_timestamp()
    UNION ALL
    SELECT 1
      FROM jsonb_array_elements_text(receipt.delegation_digests) d(value)
      JOIN public.ada_revocations r
        ON r.tenant_id=p_tenant_id AND r.subject_type='delegation' AND r.subject_digest=d.value
     WHERE r.effective_at<=clock_timestamp()
  ) THEN
    RAISE EXCEPTION 'delegation was revoked before execution' USING ERRCODE='P0001';
  END IF;

  expected_idempotency := 'adae:' || p_tenant_id::text || ':' || p_action_jti;
  IF p_idempotency_key IS DISTINCT FROM expected_idempotency OR
     jsonb_typeof(p_event_json) IS DISTINCT FROM 'object' OR
     p_event_json->>'event_type' IS DISTINCT FROM 'claimed' OR
     p_event_json->>'action_jti' IS DISTINCT FROM p_action_jti OR
     p_event_json->>'executor_id' IS DISTINCT FROM p_executor_id OR
     p_event_json->>'idempotency_key' IS DISTINCT FROM expected_idempotency OR
     p_event_json->>'attempt_id' IS DISTINCT FROM p_attempt_id::text OR
     p_event_json->>'previous_event_digest' IS NOT NULL OR
     p_event_json IS DISTINCT FROM p_event_canonical::jsonb OR
     pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_event_canonical,'UTF8')),'hex') IS DISTINCT FROM p_event_digest THEN
    RAISE EXCEPTION 'execution claim evidence canonicalization or binding failed' USING ERRCODE='22023';
  END IF;

  INSERT INTO public.ada_action_execution_attempts(
    id,tenant_id,action_jti,action_digest,idempotency_key,executor_id,status,claimed_at
  ) VALUES (
    p_attempt_id,p_tenant_id,p_action_jti,p_action_digest,expected_idempotency,
    p_executor_id,'claimed',p_claimed_at
  );
  INSERT INTO public.ada_action_execution_events(
    id,tenant_id,action_jti,sequence_id,event_type,event_json,event_canonical,
    previous_event_digest,event_digest,created_at
  ) VALUES (
    pg_catalog.gen_random_uuid(),p_tenant_id,p_action_jti,1,'claimed',p_event_json,p_event_canonical,
    NULL,p_event_digest,p_claimed_at
  );
  RETURN jsonb_build_object(
    'attempt_id',p_attempt_id,'idempotency_key',expected_idempotency,
    'status','claimed','claimed_at',p_claimed_at,'event_digest',p_event_digest,
    'receipt_context',to_jsonb(receipt)
  );
END
$$;

CREATE OR REPLACE FUNCTION public.ada_complete_action_execution_v1(
  p_tenant_id uuid,
  p_action_jti text,
  p_status text,
  p_completed_at timestamptz,
  p_result_json jsonb,
  p_result_digest text,
  p_failure_code text,
  p_event_json jsonb,
  p_event_canonical text,
  p_event_digest text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  attempt public.ada_action_execution_attempts%ROWTYPE;
  last_event public.ada_action_execution_events%ROWTYPE;
BEGIN
  IF p_tenant_id IS NULL OR coalesce(p_action_jti,'')='' OR
     p_status NOT IN ('succeeded','failed','indeterminate') OR p_completed_at IS NULL OR
     jsonb_typeof(p_result_json) IS DISTINCT FROM 'object' OR
     coalesce(p_result_digest,'') !~ '^[0-9a-f]{64}$' OR
     p_event_json IS DISTINCT FROM p_event_canonical::jsonb OR
     pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_event_canonical,'UTF8')),'hex') IS DISTINCT FROM p_event_digest THEN
    RAISE EXCEPTION 'execution completion evidence is invalid' USING ERRCODE='22023';
  END IF;
  SELECT * INTO attempt FROM public.ada_action_execution_attempts
   WHERE tenant_id=p_tenant_id AND action_jti=p_action_jti FOR UPDATE;
  IF NOT FOUND OR attempt.status<>'claimed' THEN
    RAISE EXCEPTION 'execution receipt is already terminal or has no active claim' USING ERRCODE='P0001';
  END IF;
  SELECT * INTO last_event FROM public.ada_action_execution_events
   WHERE tenant_id=p_tenant_id AND action_jti=p_action_jti
   ORDER BY sequence_id DESC LIMIT 1;
  IF NOT FOUND OR p_event_json->>'event_type' IS DISTINCT FROM p_status OR
     p_event_json->>'action_jti' IS DISTINCT FROM p_action_jti OR
     p_event_json->>'previous_event_digest' IS DISTINCT FROM last_event.event_digest OR
     p_event_json->>'sequence_id' IS DISTINCT FROM (last_event.sequence_id+1)::text OR
     p_event_json->>'attempt_id' IS DISTINCT FROM attempt.id::text OR
     p_event_json->>'result_digest' IS DISTINCT FROM p_result_digest THEN
    RAISE EXCEPTION 'execution completion event does not extend the event chain' USING ERRCODE='P0001';
  END IF;
  UPDATE public.ada_action_execution_attempts
     SET status=p_status,completed_at=p_completed_at,result_json=p_result_json,
         result_digest=p_result_digest,failure_code=p_failure_code
   WHERE tenant_id=p_tenant_id AND action_jti=p_action_jti;
  INSERT INTO public.ada_action_execution_events(
    id,tenant_id,action_jti,sequence_id,event_type,event_json,event_canonical,
    previous_event_digest,event_digest,created_at
  ) VALUES (
    pg_catalog.gen_random_uuid(),p_tenant_id,p_action_jti,last_event.sequence_id+1,p_status,
    p_event_json,p_event_canonical,last_event.event_digest,p_event_digest,p_completed_at
  );
  RETURN jsonb_build_object(
    'status',p_status,'completed_at',p_completed_at,'result_digest',p_result_digest,
    'event_digest',p_event_digest
  );
END
$$;


ALTER FUNCTION public.ada_guard_execution_context_immutable() SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.ada_guard_execution_attempt_transition() SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.ada_guard_delegation_usage_update() SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.ada_reject_immutable_ledger_mutation() SET search_path = pg_catalog, pg_temp;

REVOKE ALL ON FUNCTION public.ada_guard_execution_context_immutable() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_guard_execution_attempt_transition() FROM PUBLIC, anon, authenticated;

REVOKE ALL ON FUNCTION public.ada_claim_action_execution_v1(
  uuid,text,text,text,text,text,text[],uuid,timestamptz,text,jsonb,text,text
) FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.ada_complete_action_execution_v1(
  uuid,text,text,timestamptz,jsonb,text,text,jsonb,text,text
) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.ada_claim_action_execution_v1(
  uuid,text,text,text,text,text,text[],uuid,timestamptz,text,jsonb,text,text
) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_complete_action_execution_v1(
  uuid,text,text,timestamptz,jsonb,text,text,jsonb,text,text
) TO service_role;
