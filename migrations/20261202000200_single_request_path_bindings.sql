-- ADAE hardening v1 / H2 + M4 + M7: one hardened request path.
--
-- * Revocation-subject digest helpers shared with ada_ledger.revocation_subjects.
-- * ada_action_receipt_bindings: what the hardened acceptance proved
--   (validity window, execute_before, dependency set, accepted epoch).
-- * ada_claim_action_execution_v1 (same signature, same grants) now rechecks
--   delegation expiry, the execution window and revocation of every
--   dependency (delegation, key, principal, workload, executor) under the
--   tenant revocation lock at the execution edge. Receipts accepted by the
--   legacy v3 path have no binding and are refused (fail closed).
-- * ada_consume_action_bundle_v3 keeps its signature for the rollout window
--   but no longer truncates amount_minor ('0.4' -> 0, '-1', '1.0' rejected).
--   The 0.18.0 runtime never calls v3; see 20261202000950 to revoke it.
-- The acceptance RPC itself is defined in 20261202000900_accept_action_v4.sql.

-- ---------------------------------------------------------------------------
-- Revocation subject digests (shared with ada_ledger.revocation_subjects).
-- principal: sha256(JCS({"adae_subject":"principal/1","value":<principal>}))
-- key:       sha256(RFC 7638 JSON {"crv":..,"kty":..,"x":..}) as lowercase hex
-- delegation: the delegation digest itself (unchanged, legacy compatible)
-- Digest spaces cannot collide because their preimages are structurally distinct.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.ada_principal_subject_digest_v1(p_principal text)
RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
    '{"adae_subject":"principal/1","value":' || pg_catalog.to_json(p_principal)::text || '}', 'UTF8')), 'hex')
$$;

CREATE OR REPLACE FUNCTION public.ada_key_subject_digest_v1(p_jwk jsonb)
RETURNS text LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF pg_catalog.jsonb_typeof(p_jwk) IS DISTINCT FROM 'object'
     OR p_jwk->>'kty' IS DISTINCT FROM 'OKP' OR p_jwk->>'crv' IS DISTINCT FROM 'Ed25519'
     OR coalesce(p_jwk->>'x','') !~ '^[A-Za-z0-9_-]{43}$' THEN
    RAISE EXCEPTION 'adae:invalid_key subject key is not a public Ed25519 JWK' USING ERRCODE='22023';
  END IF;
  RETURN pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
    '{"crv":' || pg_catalog.to_json(p_jwk->>'crv')::text ||
    ',"kty":' || pg_catalog.to_json(p_jwk->>'kty')::text ||
    ',"x":' || pg_catalog.to_json(p_jwk->>'x')::text || '}', 'UTF8')), 'hex');
END
$$;

-- Every revocation subject a verified chain depends on, derived from the signed
-- envelopes themselves so that a caller can never omit one.
CREATE OR REPLACE FUNCTION public.ada_chain_revocation_subjects_v1(p_chain jsonb)
RETURNS text[] LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  item jsonb; payload jsonb; subjects text[] := ARRAY[]::text[];
BEGIN
  FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(p_chain) x(value)
  LOOP
    payload := (item->>'envelope_canonical')::jsonb->'payload';
    subjects := subjects
      || (item->>'delegation_digest')
      || public.ada_principal_subject_digest_v1(payload->>'issuer')
      || public.ada_principal_subject_digest_v1(payload->>'delegatee')
      || public.ada_key_subject_digest_v1(payload->'delegatee_signing_key');
  END LOOP;
  RETURN ARRAY(SELECT DISTINCT s FROM pg_catalog.unnest(subjects) u(s) ORDER BY s);
END
$$;

-- ---------------------------------------------------------------------------
-- Receipt bindings: the facts the hardened acceptance path proved, re-read at
-- the execution edge (delegation expiry, execution window, dependency set).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.ada_action_receipt_bindings (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  action_jti text NOT NULL,
  action_digest text NOT NULL CHECK (action_digest ~ '^[0-9a-f]{64}$'),
  chain_digests text[] NOT NULL CHECK (cardinality(chain_digests) BETWEEN 1 AND 16),
  subject_digests text[] NOT NULL CHECK (cardinality(subject_digests) BETWEEN 1 AND 512),
  delegation_not_before timestamptz NOT NULL,
  delegation_not_after timestamptz NOT NULL,
  execute_before timestamptz NOT NULL,
  accepted_epoch bigint NOT NULL CHECK (accepted_epoch >= 0),
  consumer_id text NOT NULL CHECK (length(consumer_id) BETWEEN 1 AND 512),
  request_profile text NOT NULL CHECK (length(request_profile) BETWEEN 1 AND 128),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, action_jti),
  FOREIGN KEY (tenant_id, action_jti)
    REFERENCES public.ada_accepted_actions(tenant_id, action_jti) ON DELETE RESTRICT,
  CHECK (delegation_not_after > delegation_not_before),
  CHECK (execute_before > created_at - interval '1 second')
);
DROP TRIGGER IF EXISTS ada_action_receipt_bindings_append_only ON public.ada_action_receipt_bindings;
CREATE TRIGGER ada_action_receipt_bindings_append_only
  BEFORE UPDATE OR DELETE ON public.ada_action_receipt_bindings
  FOR EACH ROW EXECUTE FUNCTION public.ada_reject_immutable_ledger_mutation();
ALTER TABLE public.ada_action_receipt_bindings ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ada_action_receipt_bindings_tenant_read ON public.ada_action_receipt_bindings;
CREATE POLICY ada_action_receipt_bindings_tenant_read ON public.ada_action_receipt_bindings
  FOR SELECT TO authenticated USING (EXISTS (
    SELECT 1 FROM public.ada_tenant_memberships m
     WHERE m.tenant_id=ada_action_receipt_bindings.tenant_id AND m.user_id=(SELECT auth.uid())
  ));
REVOKE ALL ON TABLE public.ada_action_receipt_bindings FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON TABLE public.ada_action_receipt_bindings TO authenticated, service_role;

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
  binding public.ada_action_receipt_bindings%ROWTYPE;
  exec_subjects text[];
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

  -- Hardening v1 (M4 / migration 006 gap): the receipt must have been
  -- accepted through the hardened path, its delegation chain must still be
  -- valid, its execution window open, and no dependency (delegation, key,
  -- principal, workload, executor) may be revoked at execution time.
  SELECT * INTO binding FROM public.ada_action_receipt_bindings
   WHERE tenant_id=p_tenant_id AND action_jti=p_action_jti;
  IF NOT FOUND OR binding.action_digest IS DISTINCT FROM p_action_digest THEN
    RAISE EXCEPTION 'adae:receipt_not_hardened receipt was not accepted through the hardened request path' USING ERRCODE='P0001';
  END IF;
  IF binding.delegation_not_after <= pg_catalog.clock_timestamp() THEN
    RAISE EXCEPTION 'adae:delegation_expired delegation chain expired before execution' USING ERRCODE='P0001';
  END IF;
  IF binding.execute_before <= pg_catalog.clock_timestamp() THEN
    RAISE EXCEPTION 'adae:execution_window_elapsed accepted receipt execution window has elapsed' USING ERRCODE='P0001';
  END IF;
  exec_subjects := binding.subject_digests || public.ada_principal_subject_digest_v1(p_executor_id);
  IF EXISTS (
       SELECT 1 FROM public.ada_revocation_events e
        WHERE e.tenant_id=p_tenant_id AND e.revoked_digest = ANY(exec_subjects)
          AND e.effective_at <= pg_catalog.clock_timestamp())
     OR EXISTS (
       SELECT 1 FROM public.ada_revocations r
        WHERE r.tenant_id=p_tenant_id AND r.effective_at <= pg_catalog.clock_timestamp()
          AND (r.subject_digest = ANY(exec_subjects)
               OR pg_catalog.regexp_replace(r.subject_digest,'^sha256:','') = ANY(exec_subjects))) THEN
    RAISE EXCEPTION 'adae:revoked a dependency of this receipt was revoked before execution' USING ERRCODE='P0001';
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
    IF a ? 'amount_minor' AND a->'amount_minor' IS DISTINCT FROM 'null'::jsonb
       AND (jsonb_typeof(a->'amount_minor') IS DISTINCT FROM 'number'
            OR (a->>'amount_minor') !~ '^(0|[1-9][0-9]{0,23})$') THEN
      RAISE EXCEPTION 'amount_minor must be a non-negative JSON integer' USING ERRCODE='22023';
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
REVOKE ALL ON FUNCTION public.ada_claim_action_execution_v1(
  uuid,text,text,text,text,text,text[],uuid,timestamptz,text,jsonb,text,text
) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.ada_claim_action_execution_v1(
  uuid,text,text,text,text,text,text[],uuid,timestamptz,text,jsonb,text,text
) TO service_role;
REVOKE ALL ON FUNCTION public.ada_principal_subject_digest_v1(text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_key_subject_digest_v1(jsonb) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_chain_revocation_subjects_v1(jsonb) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ada_principal_subject_digest_v1(text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_key_subject_digest_v1(jsonb) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_chain_revocation_subjects_v1(jsonb) TO service_role;
