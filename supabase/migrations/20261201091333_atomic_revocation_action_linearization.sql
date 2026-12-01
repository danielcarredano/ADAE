-- ADAE atomic revocation/action linearization v1.
-- Apply after 202611300003_revocation_ack_exact_epoch.sql.
-- Runtime action acceptance and revocation epoch append serialize on the same
-- tenant lock. Unacknowledged or corrupt revocation history blocks the action
-- before the nonce, action receipt, budgets, or audit event are written.

CREATE OR REPLACE FUNCTION public.ada_append_revocation_event(
  p_tenant_id uuid,
  p_expected_epoch bigint,
  p_revoked_digest text,
  p_reason_code text,
  p_effective_at timestamptz,
  p_event_digest text,
  p_signed_event text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE
  current_epoch bigint := 0;
  next_epoch bigint;
  previous_digest text;
  inserted_at timestamptz;
BEGIN
  IF p_tenant_id IS NULL OR p_expected_epoch IS NULL OR p_expected_epoch < 0
     OR coalesce(p_revoked_digest, '') !~ '^[0-9a-f]{64}$'
     OR coalesce(p_event_digest, '') !~ '^[0-9a-f]{64}$'
     OR coalesce(p_reason_code, '') !~ '^[a-z][a-z0-9_]{0,63}$'
     OR p_effective_at IS NULL
     OR coalesce(length(p_signed_event), 0) NOT BETWEEN 16 AND 65536 THEN
    RAISE EXCEPTION 'invalid revocation event fields' USING ERRCODE = '22023';
  END IF;

  -- One transaction lock per tenant serializes epoch assignment across workers.
  PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id::text || ':ada-revocation-epoch', 0));
  inserted_at := clock_timestamp();
  SELECT epoch, event_digest INTO current_epoch, previous_digest
    FROM public.ada_revocation_epochs
    WHERE tenant_id = p_tenant_id
    ORDER BY epoch DESC LIMIT 1;
  current_epoch := coalesce(current_epoch, 0);
  IF p_expected_epoch <> current_epoch THEN
    RAISE EXCEPTION 'stale revocation epoch: expected %, current %', p_expected_epoch, current_epoch
      USING ERRCODE = '40001';
  END IF;
  next_epoch := current_epoch + 1;

  INSERT INTO public.ada_revocation_epochs(tenant_id, epoch, event_digest, previous_epoch_digest, created_at)
    VALUES (p_tenant_id, next_epoch, p_event_digest, previous_digest, inserted_at);
  INSERT INTO public.ada_revocation_events(
    tenant_id, epoch, revoked_digest, reason_code, effective_at, event_digest, signed_event, created_at
  ) VALUES (
    p_tenant_id, next_epoch, p_revoked_digest, p_reason_code, p_effective_at, p_event_digest, p_signed_event, inserted_at
  );

  RETURN jsonb_build_object(
    'tenant_id', p_tenant_id, 'epoch', next_epoch, 'event_digest', p_event_digest,
    'previous_epoch_digest', previous_digest, 'created_at', inserted_at
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.ada_append_revocation_event(uuid,bigint,text,text,timestamptz,text,text)
  FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.ada_append_revocation_event(uuid,bigint,text,text,timestamptz,text,text)
  TO service_role;
COMMENT ON FUNCTION public.ada_append_revocation_event(uuid,bigint,text,text,timestamptz,text,text)
  IS 'Appends a tenant-scoped monotonic revocation epoch under the same advisory transaction lock used by atomic action acceptance.';

CREATE OR REPLACE FUNCTION public.ada_consume_action_bundle_v3(
  p_tenant_id uuid, p_nonce text, p_nonce_expires_at timestamptz,
  p_actions jsonb, p_delegations jsonb, p_consumer_id text,
  p_evidence jsonb DEFAULT '[]'::jsonb, p_verification jsonb DEFAULT '{}'::jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY INVOKER
SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE
  a jsonb; d jsonb; e jsonb; lk record;
  calls_now bigint; spend_now numeric(24,0); currency_now text;
  max_calls_now bigint; max_spend_now numeric(24,0);
  calls_next bigint; spend_next numeric(24,0); amount numeric(24,0);
  action_count integer := 0; chain_head text; agent text; terminal_digest text;
  committed_at timestamptz := clock_timestamp();
  revocation_epoch_count bigint; revocation_event_count bigint;
  revocation_head bigint; broken_epoch_links bigint;
BEGIN
  IF p_tenant_id IS NULL OR coalesce(length(p_nonce),0)<16 OR length(p_nonce)>256
     OR p_nonce_expires_at IS NULL OR p_nonce_expires_at<=committed_at
     OR p_nonce_expires_at>committed_at+interval '10 minutes' THEN
    RAISE EXCEPTION 'tenant and valid one-time nonce with <=10 minute lifetime required' USING ERRCODE='22023';
  END IF;
  IF coalesce(length(p_consumer_id),0) NOT BETWEEN 1 AND 512 THEN
    RAISE EXCEPTION 'authenticated revocation consumer identity is required' USING ERRCODE='22023';
  END IF;

  -- Serialize with ada_append_revocation_event on the same tenant-scoped lock.
  -- This is the action/revocation linearization point: an action is either
  -- committed before a new revocation epoch, or sees that epoch and its exact
  -- consumer acknowledgement before it can consume a nonce or append a receipt.
  PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id::text || ':ada-revocation-epoch', 0));

  SELECT count(*)::bigint,coalesce(max(epoch),0)::bigint,
         count(*) FILTER (
           WHERE (epoch=1 AND previous_epoch_digest IS NOT NULL)
              OR (epoch>1 AND previous_epoch_digest IS DISTINCT FROM prior_digest)
         )::bigint
    INTO revocation_epoch_count,revocation_head,broken_epoch_links
  FROM (
    SELECT epoch,previous_epoch_digest,
           lag(event_digest) OVER (ORDER BY epoch) AS prior_digest
    FROM public.ada_revocation_epochs WHERE tenant_id=p_tenant_id
  ) epoch_chain;
  SELECT count(*)::bigint INTO revocation_event_count
    FROM public.ada_revocation_events WHERE tenant_id=p_tenant_id;
  IF revocation_epoch_count<>revocation_head
     OR revocation_event_count<>revocation_epoch_count
     OR broken_epoch_links<>0 THEN
    RAISE EXCEPTION 'revocation history is incomplete or its digest chain is inconsistent'
      USING ERRCODE='P0001';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.ada_revocation_events e
    LEFT JOIN public.ada_revocation_delivery_acks a
      ON a.tenant_id=e.tenant_id AND a.event_digest=e.event_digest
     AND a.consumer_id=p_consumer_id
    WHERE e.tenant_id=p_tenant_id
      AND (a.id IS NULL OR a.consumer_epoch<>e.epoch)
  ) THEN
    RAISE EXCEPTION 'consumer revocation state is stale or incompletely acknowledged'
      USING ERRCODE='P0001';
  END IF;
  committed_at := clock_timestamp();
  -- Revalidate time-bounded credentials after lock acquisition: contention
  -- must never extend the signed HTTP nonce or the authenticated workload SVID.
  IF p_nonce_expires_at<=committed_at
     OR p_nonce_expires_at>committed_at+interval '10 minutes' THEN
    RAISE EXCEPTION 'signed action nonce expired while waiting for revocation serialization'
      USING ERRCODE='22023';
  END IF;
  IF jsonb_typeof(p_verification) IS DISTINCT FROM 'object'
     OR jsonb_typeof(p_verification->'spiffe_identity') IS DISTINCT FROM 'object'
     OR coalesce(p_verification->'spiffe_identity'->>'spiffe_id','')<>p_consumer_id
     OR coalesce(p_verification->'spiffe_identity'->>'svid_expires_at','') !~ '^[0-9]{1,12}$'
     OR (p_verification->'spiffe_identity'->>'svid_expires_at')::bigint<=floor(extract(epoch FROM committed_at))
     OR jsonb_typeof(p_verification->'spiffe_identity'->'svid_audience') IS DISTINCT FROM 'array'
     OR coalesce(jsonb_array_length(p_verification->'spiffe_identity'->'svid_audience'),0)<>1 THEN
    RAISE EXCEPTION 'authenticated workload identity evidence is missing, mismatched, or expired'
      USING ERRCODE='P0001';
  END IF;

  IF coalesce(jsonb_typeof(p_actions),'null')<>'array' OR jsonb_array_length(p_actions)=0
     OR coalesce(jsonb_typeof(p_delegations),'null')<>'array' OR jsonb_array_length(p_delegations)=0
     OR coalesce(jsonb_typeof(p_evidence),'null')<>'array' THEN
    RAISE EXCEPTION 'actions and delegations must be non-empty arrays; evidence must be an array' USING ERRCODE='22023';
  END IF;
  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_delegations) x(value)
    WHERE jsonb_typeof(value)<>'object' OR coalesce(value->>'delegation_digest','')=''
      OR (value ? 'max_calls' AND value->>'max_calls' IS NOT NULL AND (value->>'max_calls') !~ '^[1-9][0-9]*$')
      OR (value ? 'max_spend_minor' AND value->>'max_spend_minor' IS NOT NULL AND (value->>'max_spend_minor') !~ '^(0|[1-9][0-9]*)$')
      OR (value->>'currency' IS NOT NULL AND (value->>'currency') !~ '^[A-Z]{3}$')
  ) THEN RAISE EXCEPTION 'malformed delegation digest, ceiling or currency' USING ERRCODE='22023'; END IF;
  IF EXISTS (SELECT value->>'delegation_digest' FROM jsonb_array_elements(p_delegations) x(value)
             GROUP BY value->>'delegation_digest' HAVING count(*)>1) THEN
    RAISE EXCEPTION 'duplicate delegation digest' USING ERRCODE='22023';
  END IF;

  -- The nonce, ledger updates and verification evidence commit or roll back together.
  INSERT INTO public.ada_request_nonces(tenant_id,nonce,expires_at)
  VALUES(p_tenant_id,p_nonce,p_nonce_expires_at);

  -- Deterministic advisory-lock order prevents multi-chain bundle deadlocks.
  FOR lk IN
    SELECT DISTINCT value->>'agent_id' AS agent_id, value->>'delegation_digest' AS delegation_digest
    FROM jsonb_array_elements(p_actions) x(value) ORDER BY 1,2
  LOOP
    IF coalesce(lk.agent_id,'')='' OR coalesce(lk.delegation_digest,'')='' THEN
      RAISE EXCEPTION 'action agent and delegation identifiers required' USING ERRCODE='22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id::text||'|'||lk.agent_id||'|'||lk.delegation_digest,0));
  END LOOP;

  -- Persist the signed ceilings on first use. Existing ceilings can never be widened.
  FOR d IN SELECT value FROM jsonb_array_elements(p_delegations) x(value) ORDER BY value->>'delegation_digest'
  LOOP
    INSERT INTO public.ada_delegation_usage(
      tenant_id,delegation_digest,calls,spend_minor,currency,updated_at,max_calls,max_spend_minor
    ) VALUES (
      p_tenant_id,d->>'delegation_digest',0,0,d->>'currency',committed_at,
      nullif(d->>'max_calls','')::bigint,nullif(d->>'max_spend_minor','')::numeric
    ) ON CONFLICT(tenant_id,delegation_digest) DO NOTHING;
    SELECT calls,spend_minor,currency,max_calls,max_spend_minor
      INTO calls_now,spend_now,currency_now,max_calls_now,max_spend_now
    FROM public.ada_delegation_usage
    WHERE tenant_id=p_tenant_id AND delegation_digest=d->>'delegation_digest' FOR UPDATE;
    IF max_calls_now IS DISTINCT FROM nullif(d->>'max_calls','')::bigint
       OR max_spend_now IS DISTINCT FROM nullif(d->>'max_spend_minor','')::numeric THEN
      RAISE EXCEPTION 'signed delegation ceilings differ from immutable ledger record' USING ERRCODE='P0001';
    END IF;
    IF currency_now IS NOT NULL AND d->>'currency' IS NOT NULL AND currency_now IS DISTINCT FROM d->>'currency' THEN
      RAISE EXCEPTION 'delegation usage currency is immutable' USING ERRCODE='P0001';
    END IF;
  END LOOP;

  FOR e IN SELECT value FROM jsonb_array_elements(p_evidence) x(value)
  LOOP
    IF jsonb_typeof(e)<>'object' OR coalesce(e->>'object_kind','')=''
       OR coalesce(e->>'object_digest','')='' OR coalesce(e->>'compact_jws','')=''
       OR jsonb_typeof(e->'claims')<>'object' THEN
      RAISE EXCEPTION 'attestation evidence item incomplete' USING ERRCODE='22023';
    END IF;
    INSERT INTO public.ada_attestation_objects(
      tenant_id,object_kind,object_digest,jti,issuer,subject,issued_at,expires_at,compact_jws,claims,received_at
    ) VALUES (
      p_tenant_id,e->>'object_kind',e->>'object_digest',e->>'jti',e->>'issuer',
      nullif(e->>'subject',''),nullif(e->>'issued_at','')::timestamptz,
      nullif(e->>'expires_at','')::timestamptz,e->>'compact_jws',e->'claims',committed_at
    ) ON CONFLICT(tenant_id,object_kind,object_digest) DO NOTHING;
  END LOOP;

  FOR a IN SELECT value FROM jsonb_array_elements(p_actions) x(value)
  LOOP
    IF jsonb_typeof(a)<>'object' OR coalesce(a->>'jti','')=''
       OR coalesce(a->>'action_digest','')='' OR coalesce(a->>'agent_id','')=''
       OR coalesce(a->>'delegation_digest','')='' THEN
      RAISE EXCEPTION 'action JTI, digest, agent and terminal delegation required' USING ERRCODE='22023';
    END IF;
    IF NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_delegations) x(value)
                  WHERE value->>'delegation_digest'=a->>'delegation_digest') THEN
      RAISE EXCEPTION 'terminal delegation missing from verified chain' USING ERRCODE='22023';
    END IF;
    amount:=coalesce(nullif(a->>'amount_minor','')::numeric,0);
    IF amount<0 OR (amount>0 AND coalesce(a->>'currency','') !~ '^[A-Z]{3}$') THEN
      RAISE EXCEPTION 'invalid action amount or currency' USING ERRCODE='22023';
    END IF;
    agent:=a->>'agent_id'; terminal_digest:=a->>'delegation_digest';
    SELECT action_digest INTO chain_head FROM public.ada_accepted_actions
    WHERE tenant_id=p_tenant_id AND agent_id=agent AND delegation_digest=terminal_digest
    ORDER BY sequence_id DESC LIMIT 1 FOR UPDATE;
    IF a->>'previous_action_digest' IS DISTINCT FROM chain_head THEN
      RAISE EXCEPTION 'action receipt does not extend durable chain head' USING ERRCODE='P0001';
    END IF;
    INSERT INTO public.ada_accepted_actions(
      tenant_id,action_jti,action_digest,agent_id,delegation_digest,previous_action_digest,accepted_at
    ) VALUES(p_tenant_id,a->>'jti',a->>'action_digest',agent,terminal_digest,chain_head,committed_at);

    FOR d IN SELECT value FROM jsonb_array_elements(p_delegations) x(value) ORDER BY value->>'delegation_digest'
    LOOP
      SELECT calls,spend_minor,currency,max_calls,max_spend_minor
        INTO calls_now,spend_now,currency_now,max_calls_now,max_spend_now
      FROM public.ada_delegation_usage
      WHERE tenant_id=p_tenant_id AND delegation_digest=d->>'delegation_digest' FOR UPDATE;
      calls_next:=calls_now+1; spend_next:=spend_now+amount;
      IF max_calls_now IS NOT NULL AND calls_next>max_calls_now THEN
        RAISE EXCEPTION 'durable delegation max_calls ceiling exceeded' USING ERRCODE='P0001';
      END IF;
      IF amount>0 AND a->>'currency' IS DISTINCT FROM d->>'currency' THEN
        RAISE EXCEPTION 'delegation action currency mismatch' USING ERRCODE='P0001';
      END IF;
      IF max_spend_now IS NOT NULL THEN
        IF amount>0 AND currency_now IS NOT NULL AND currency_now IS DISTINCT FROM a->>'currency' THEN
          RAISE EXCEPTION 'durable delegation usage currency mismatch' USING ERRCODE='P0001';
        END IF;
        IF spend_next>max_spend_now THEN
          RAISE EXCEPTION 'durable delegation max_spend_minor ceiling exceeded' USING ERRCODE='P0001';
        END IF;
      END IF;
      UPDATE public.ada_delegation_usage
      SET calls=calls_next,spend_minor=spend_next,currency=coalesce(currency,d->>'currency'),updated_at=committed_at
      WHERE tenant_id=p_tenant_id AND delegation_digest=d->>'delegation_digest';
    END LOOP;
    action_count:=action_count+1;
  END LOOP;

  IF p_verification IS NOT NULL AND p_verification<>'{}'::jsonb THEN
    IF jsonb_typeof(p_verification)<>'object' OR coalesce(p_verification->>'bundle_digest','')=''
       OR coalesce(p_verification->>'profile_version','')=''
       OR coalesce(p_verification->>'trust_policy_version','')=''
       OR coalesce(p_verification->>'result_digest','')=''
       OR jsonb_typeof(p_verification->'result_json')<>'object' THEN
      RAISE EXCEPTION 'verification record incomplete' USING ERRCODE='22023';
    END IF;
    INSERT INTO public.ada_verification_results(
      tenant_id,bundle_digest,profile_version,trust_policy_version,result_digest,result_json,verified_at
    ) VALUES(
      p_tenant_id,p_verification->>'bundle_digest',p_verification->>'profile_version',
      p_verification->>'trust_policy_version',p_verification->>'result_digest',
      p_verification->'result_json',committed_at
    );
  END IF;
  RETURN jsonb_build_object('accepted_actions',action_count,'delegation_nodes_accounted',jsonb_array_length(p_delegations),
    'nonce_consumed',true,'committed_at',committed_at);
EXCEPTION WHEN unique_violation THEN
  RAISE EXCEPTION 'replay detected: nonce, action receipt, or attestation identifier already accepted' USING ERRCODE='23505';
END;
$function$;

REVOKE ALL ON FUNCTION public.ada_consume_action_bundle_v3(uuid,text,timestamptz,jsonb,jsonb,text,jsonb,jsonb) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.ada_consume_action_bundle_v3(uuid,text,timestamptz,jsonb,jsonb,text,jsonb,jsonb) TO service_role;
REVOKE EXECUTE ON FUNCTION public.ada_consume_action_bundle_v2(uuid,text,timestamptz,jsonb,jsonb,jsonb,jsonb) FROM service_role;
COMMENT ON FUNCTION public.ada_consume_action_bundle_v3(uuid,text,timestamptz,jsonb,jsonb,text,jsonb,jsonb)
IS 'Atomic action acceptance linearized with tenant revocation epochs; requires complete exact-epoch acknowledgements for the authenticated workload consumer before nonce or action receipt writes.';
