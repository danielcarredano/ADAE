-- ADAE tool-execution boundary: immutable receipt context, one-time claims,
-- and append-only hash-linked execution events. All external effects happen
-- only after the durable claim function commits.

CREATE TABLE public.ada_action_receipt_context (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  action_jti text NOT NULL,
  action_digest text NOT NULL CHECK (action_digest ~ '^[0-9a-f]{64}$'),
  action_record_json jsonb NOT NULL CHECK (jsonb_typeof(action_record_json)='object'),
  parameters_json jsonb NOT NULL CHECK (jsonb_typeof(parameters_json)='object'),
  parameters_digest text NOT NULL CHECK (parameters_digest ~ '^[0-9a-f]{64}$'),
  delegation_digests jsonb NOT NULL CHECK (jsonb_typeof(delegation_digests)='array'),
  verification_json jsonb NOT NULL CHECK (jsonb_typeof(verification_json)='object'),
  verification_digest text NOT NULL CHECK (verification_digest ~ '^[0-9a-f]{64}$'),
  evidence_digest text NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, action_jti),
  FOREIGN KEY (tenant_id, action_jti)
    REFERENCES public.ada_accepted_actions(tenant_id, action_jti) ON DELETE RESTRICT,
  CHECK (jsonb_array_length(delegation_digests) BETWEEN 1 AND 16)
);

CREATE TABLE public.ada_action_execution_attempts (
  id uuid NOT NULL,
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  action_jti text NOT NULL,
  action_digest text NOT NULL CHECK (action_digest ~ '^[0-9a-f]{64}$'),
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 16 AND 512),
  executor_id text NOT NULL CHECK (length(executor_id) BETWEEN 1 AND 512),
  status text NOT NULL CHECK (status IN ('claimed','succeeded','failed','indeterminate')),
  claimed_at timestamptz NOT NULL,
  completed_at timestamptz,
  result_json jsonb,
  result_digest text CHECK (result_digest IS NULL OR result_digest ~ '^[0-9a-f]{64}$'),
  failure_code text CHECK (failure_code IS NULL OR failure_code ~ '^[a-z][a-z0-9_]{0,63}$'),
  PRIMARY KEY (tenant_id, action_jti),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key),
  FOREIGN KEY (tenant_id, action_jti)
    REFERENCES public.ada_action_receipt_context(tenant_id, action_jti) ON DELETE RESTRICT,
  CHECK (
    (status='claimed' AND completed_at IS NULL AND result_json IS NULL AND result_digest IS NULL)
    OR (status<>'claimed' AND completed_at IS NOT NULL AND result_json IS NOT NULL AND result_digest IS NOT NULL)
  )
);

CREATE TABLE public.ada_action_execution_events (
  id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  action_jti text NOT NULL,
  sequence_id bigint NOT NULL CHECK (sequence_id >= 1),
  event_type text NOT NULL CHECK (event_type IN ('claimed','succeeded','failed','indeterminate')),
  event_json jsonb NOT NULL CHECK (jsonb_typeof(event_json)='object'),
  event_canonical text NOT NULL,
  previous_event_digest text CHECK (previous_event_digest IS NULL OR previous_event_digest ~ '^[0-9a-f]{64}$'),
  event_digest text NOT NULL CHECK (event_digest ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, action_jti, sequence_id),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, action_jti)
    REFERENCES public.ada_action_execution_attempts(tenant_id, action_jti) ON DELETE RESTRICT,
  CHECK ((sequence_id=1 AND previous_event_digest IS NULL) OR (sequence_id>1 AND previous_event_digest IS NOT NULL))
);

CREATE INDEX ada_execution_events_action_idx
  ON public.ada_action_execution_events(tenant_id, action_jti, sequence_id);
CREATE INDEX ada_execution_attempts_status_idx
  ON public.ada_action_execution_attempts(tenant_id, status, claimed_at DESC);

CREATE OR REPLACE FUNCTION public.ada_guard_execution_context_immutable()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'ADAE execution receipt context and events are append-only';
END $$;
CREATE TRIGGER ada_action_receipt_context_append_only
  BEFORE UPDATE OR DELETE ON public.ada_action_receipt_context
  FOR EACH ROW EXECUTE FUNCTION public.ada_guard_execution_context_immutable();
CREATE TRIGGER ada_action_execution_events_append_only
  BEFORE UPDATE OR DELETE ON public.ada_action_execution_events
  FOR EACH ROW EXECUTE FUNCTION public.ada_guard_execution_context_immutable();

CREATE OR REPLACE FUNCTION public.ada_guard_execution_attempt_transition()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'ADAE execution attempts are append-only';
  END IF;
  IF (NEW.id,NEW.tenant_id,NEW.action_jti,NEW.action_digest,NEW.idempotency_key,
      NEW.executor_id,NEW.claimed_at) IS DISTINCT FROM
     (OLD.id,OLD.tenant_id,OLD.action_jti,OLD.action_digest,OLD.idempotency_key,
      OLD.executor_id,OLD.claimed_at) THEN
    RAISE EXCEPTION 'ADAE execution attempt identity is immutable';
  END IF;
  IF OLD.status<>'claimed' OR NEW.status NOT IN ('succeeded','failed','indeterminate') THEN
    RAISE EXCEPTION 'ADAE execution attempt permits only one terminal transition';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER ada_action_execution_attempt_transition
  BEFORE UPDATE OR DELETE ON public.ada_action_execution_attempts
  FOR EACH ROW EXECUTE FUNCTION public.ada_guard_execution_attempt_transition();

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
SET search_path=pg_catalog,public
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
     encode(digest(convert_to(p_event_canonical,'UTF8'),'sha256'),'hex') IS DISTINCT FROM p_event_digest THEN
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
    gen_random_uuid(),p_tenant_id,p_action_jti,1,'claimed',p_event_json,p_event_canonical,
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
SET search_path=pg_catalog,public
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
     encode(digest(convert_to(p_event_canonical,'UTF8'),'sha256'),'hex') IS DISTINCT FROM p_event_digest THEN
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
    gen_random_uuid(),p_tenant_id,p_action_jti,last_event.sequence_id+1,p_status,
    p_event_json,p_event_canonical,last_event.event_digest,p_event_digest,p_completed_at
  );
  RETURN jsonb_build_object(
    'status',p_status,'completed_at',p_completed_at,'result_digest',p_result_digest,
    'event_digest',p_event_digest
  );
END
$$;

ALTER TABLE public.ada_action_receipt_context ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ada_action_execution_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ada_action_execution_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY ada_action_receipt_context_tenant_read ON public.ada_action_receipt_context
  FOR SELECT TO authenticated USING (EXISTS (
    SELECT 1 FROM public.ada_tenant_memberships m
     WHERE m.tenant_id=ada_action_receipt_context.tenant_id AND m.user_id=(SELECT auth.uid())
  ));
CREATE POLICY ada_action_execution_attempts_tenant_read ON public.ada_action_execution_attempts
  FOR SELECT TO authenticated USING (EXISTS (
    SELECT 1 FROM public.ada_tenant_memberships m
     WHERE m.tenant_id=ada_action_execution_attempts.tenant_id AND m.user_id=(SELECT auth.uid())
  ));
CREATE POLICY ada_action_execution_events_tenant_read ON public.ada_action_execution_events
  FOR SELECT TO authenticated USING (EXISTS (
    SELECT 1 FROM public.ada_tenant_memberships m
     WHERE m.tenant_id=ada_action_execution_events.tenant_id AND m.user_id=(SELECT auth.uid())
  ));
REVOKE ALL ON TABLE public.ada_action_receipt_context,
  public.ada_action_execution_attempts,public.ada_action_execution_events
  FROM PUBLIC,anon,authenticated,service_role;
GRANT SELECT ON TABLE public.ada_action_receipt_context,
  public.ada_action_execution_attempts,public.ada_action_execution_events
  TO authenticated,service_role;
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
