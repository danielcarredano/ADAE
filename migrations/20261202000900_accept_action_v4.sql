-- ADAE hardening v1: the single hardened acceptance RPC.
--
-- public.ada_accept_action_v4(p_request jsonb) is the only acceptance path the
-- 0.18.0 runtime uses. Python verifies Ed25519 signatures (PostgreSQL has no
-- Ed25519); this function independently re-derives and enforces everything
-- that can be checked from the signed bytes, so a caller can no longer supply
-- ceilings, digests or dependency sets as free-form data:
--
--   * each delegation digest is recomputed as sha256(JCS envelope bytes);
--   * hop index, parent linkage, attenuation (calls/spend/validity), currency
--     and the terminal action/resource/audience are re-checked from the
--     signed payloads; call/spend ceilings come ONLY from those payloads;
--   * the revocation dependency set (delegations, issuer/delegatee principals,
--     delegatee keys) is derived here and unioned with caller-supplied extra
--     subjects (root key, executor/consumer workload, transport peer ...);
--   * the per-request revocation epoch claim must equal the durable head and
--     be at most max_epoch_staleness_seconds old;
--   * amount_minor must be a JSON integer (no '0.4' -> 0 truncation);
--   * the receipt binding (delegation validity window, execute_before,
--     dependency set, accepted epoch) is persisted for the execution edge.
--
-- Everything runs under the tenant revocation lock shared with revocation
-- append and execution claims. Requires migrations 20261202000200+.

CREATE OR REPLACE FUNCTION public.ada_accept_action_v4(p_request jsonb)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
  v_tenant uuid;
  v_nonce text;
  v_nonce_expires timestamptz;
  v_consumer text;
  v_action jsonb;
  v_chain jsonb;
  v_verification jsonb;
  v_epoch_claim jsonb;
  v_now timestamptz := pg_catalog.clock_timestamp();
  v_staleness integer;
  v_execute_within integer;
  v_profile text;
  item jsonb; envelope jsonb; payload jsonb; parent jsonb;
  idx integer := 0; chain_len integer;
  digest_now text; parent_digest text := NULL;
  chain_digests text[] := ARRAY[]::text[];
  subjects text[];
  extra text;
  nbf_max bigint := 0; exp_min bigint := NULL;
  head_epoch bigint; epoch_count bigint; event_count bigint; broken bigint;
  claimed_epoch bigint; observed_at bigint;
  amount numeric(24,0); amount_text text;
  calls_now bigint; spend_now numeric(24,0);
  signed_calls bigint; signed_spend numeric(24,0); signed_currency text;
  chain_head text; terminal jsonb;
  usage_row record;
BEGIN
  IF pg_catalog.jsonb_typeof(p_request) IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION 'adae:malformed_request request must be an object' USING ERRCODE='22023';
  END IF;
  BEGIN
    v_tenant := (p_request->>'tenant_id')::uuid;
    v_nonce_expires := (p_request->>'nonce_expires_at')::timestamptz;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'adae:malformed_request tenant or nonce expiry is invalid' USING ERRCODE='22023';
  END;
  v_nonce := p_request->>'nonce';
  v_consumer := p_request->>'consumer_id';
  v_action := p_request->'action';
  v_chain := p_request->'chain';
  v_verification := p_request->'verification';
  v_epoch_claim := p_request->'epoch_claim';
  v_profile := coalesce(p_request->>'request_profile', 'adae-request/1');
  v_staleness := coalesce((p_request->>'max_epoch_staleness_seconds')::integer, 5);
  v_execute_within := coalesce((p_request->>'execute_within_seconds')::integer, 300);

  IF v_tenant IS NULL OR coalesce(pg_catalog.length(v_nonce),0) NOT BETWEEN 16 AND 256
     OR v_nonce_expires IS NULL OR v_nonce_expires <= v_now
     OR v_nonce_expires > v_now + interval '10 minutes'
     OR coalesce(pg_catalog.length(v_consumer),0) NOT BETWEEN 1 AND 512
     OR pg_catalog.jsonb_typeof(v_action) IS DISTINCT FROM 'object'
     OR pg_catalog.jsonb_typeof(v_chain) IS DISTINCT FROM 'array'
     OR pg_catalog.jsonb_array_length(v_chain) NOT BETWEEN 1 AND 16
     OR pg_catalog.jsonb_typeof(v_verification) IS DISTINCT FROM 'object'
     OR v_staleness NOT BETWEEN 0 AND 60
     OR v_execute_within NOT BETWEEN 1 AND 3600
     OR pg_catalog.length(v_profile) > 128 THEN
    RAISE EXCEPTION 'adae:malformed_request tenant, nonce, consumer, action, chain or limits invalid'
      USING ERRCODE='22023';
  END IF;

  -- Linearization point shared with ada_append_revocation_event and the
  -- execution claim RPC.
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_tenant::text || ':ada-revocation-epoch', 0));
  v_now := pg_catalog.clock_timestamp();

  SELECT count(*)::bigint, coalesce(max(epoch),0)::bigint,
         count(*) FILTER (
           WHERE (epoch=1 AND previous_epoch_digest IS NOT NULL)
              OR (epoch>1 AND previous_epoch_digest IS DISTINCT FROM prior_digest))::bigint
    INTO epoch_count, head_epoch, broken
    FROM (SELECT epoch, previous_epoch_digest,
                 pg_catalog.lag(event_digest) OVER (ORDER BY epoch) AS prior_digest
            FROM public.ada_revocation_epochs WHERE tenant_id=v_tenant) epoch_chain;
  SELECT count(*)::bigint INTO event_count FROM public.ada_revocation_events WHERE tenant_id=v_tenant;
  IF epoch_count<>head_epoch OR event_count<>epoch_count OR broken<>0 THEN
    RAISE EXCEPTION 'adae:revocation_history_inconsistent revocation history is incomplete or its digest chain is inconsistent'
      USING ERRCODE='P0001';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.ada_revocation_events e
    LEFT JOIN public.ada_revocation_delivery_acks a
      ON a.tenant_id=e.tenant_id AND a.event_digest=e.event_digest AND a.consumer_id=v_consumer
    WHERE e.tenant_id=v_tenant AND (a.id IS NULL OR a.consumer_epoch<>e.epoch)
  ) THEN
    RAISE EXCEPTION 'adae:consumer_revocation_stale consumer revocation state is stale or incompletely acknowledged'
      USING ERRCODE='P0001';
  END IF;

  -- Per-request revocation epoch: the caller must prove it has seen the
  -- current head, observed at most v_staleness seconds ago.
  IF pg_catalog.jsonb_typeof(v_epoch_claim) IS DISTINCT FROM 'object'
     OR coalesce(v_epoch_claim->>'epoch','') !~ '^(0|[1-9][0-9]{0,17})$'
     OR coalesce(v_epoch_claim->>'observed_at','') !~ '^[0-9]{1,12}$' THEN
    RAISE EXCEPTION 'adae:revocation_epoch_required request must carry its last-seen revocation epoch'
      USING ERRCODE='P0001';
  END IF;
  claimed_epoch := (v_epoch_claim->>'epoch')::bigint;
  observed_at := (v_epoch_claim->>'observed_at')::bigint;
  IF claimed_epoch <> head_epoch THEN
    RAISE EXCEPTION 'adae:revocation_epoch_gap request epoch % does not equal current epoch %', claimed_epoch, head_epoch
      USING ERRCODE='P0001';
  END IF;
  IF observed_at > pg_catalog.floor(extract(epoch FROM v_now))::bigint + 2
     OR observed_at < pg_catalog.floor(extract(epoch FROM v_now))::bigint - v_staleness THEN
    RAISE EXCEPTION 'adae:revocation_epoch_stale request epoch observation is older than % seconds', v_staleness
      USING ERRCODE='P0001';
  END IF;

  IF v_nonce_expires <= v_now OR v_nonce_expires > v_now + interval '10 minutes' THEN
    RAISE EXCEPTION 'adae:nonce_expired signed nonce expired while waiting for serialization' USING ERRCODE='22023';
  END IF;
  IF pg_catalog.jsonb_typeof(v_verification->'spiffe_identity') IS DISTINCT FROM 'object'
     OR coalesce(v_verification->'spiffe_identity'->>'spiffe_id','') <> v_consumer
     OR coalesce(v_verification->'spiffe_identity'->>'svid_expires_at','') !~ '^[0-9]{1,12}$'
     OR (v_verification->'spiffe_identity'->>'svid_expires_at')::bigint <= pg_catalog.floor(extract(epoch FROM v_now))
     OR pg_catalog.jsonb_typeof(v_verification->'spiffe_identity'->'svid_audience') IS DISTINCT FROM 'array'
     OR coalesce(pg_catalog.jsonb_array_length(v_verification->'spiffe_identity'->'svid_audience'),0)<>1 THEN
    RAISE EXCEPTION 'adae:workload_identity_invalid authenticated workload identity evidence is missing, mismatched, or expired'
      USING ERRCODE='P0001';
  END IF;

  -- Recompute and validate the signed chain.
  chain_len := pg_catalog.jsonb_array_length(v_chain);
  FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(v_chain) WITH ORDINALITY x(value, ord) ORDER BY ord
  LOOP
    IF pg_catalog.jsonb_typeof(item) IS DISTINCT FROM 'object'
       OR coalesce(item->>'delegation_digest','') !~ '^[0-9a-f]{64}$'
       OR pg_catalog.jsonb_typeof(item->'envelope_canonical') IS DISTINCT FROM 'string'
       OR pg_catalog.length(item->>'envelope_canonical') > 65536 THEN
      RAISE EXCEPTION 'adae:malformed_chain chain item %', idx USING ERRCODE='22023';
    END IF;
    digest_now := pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(item->>'envelope_canonical','UTF8')),'hex');
    IF digest_now <> item->>'delegation_digest' THEN
      RAISE EXCEPTION 'adae:chain_digest_mismatch delegation digest % is not the hash of its signed envelope', idx
        USING ERRCODE='P0001';
    END IF;
    IF digest_now = ANY(chain_digests) THEN
      RAISE EXCEPTION 'adae:malformed_chain duplicate delegation digest' USING ERRCODE='22023';
    END IF;
    BEGIN
      envelope := (item->>'envelope_canonical')::jsonb;
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'adae:malformed_chain envelope % is not JSON', idx USING ERRCODE='22023';
    END;
    payload := envelope->'payload';
    IF pg_catalog.jsonb_typeof(payload) IS DISTINCT FROM 'object'
       OR payload->>'version' IS DISTINCT FROM 'adae-delegation/1'
       OR pg_catalog.jsonb_typeof(payload->'hop') IS DISTINCT FROM 'number' OR (payload->>'hop') IS DISTINCT FROM idx::text
       OR pg_catalog.jsonb_typeof(payload->'max_calls') IS DISTINCT FROM 'number' OR (payload->>'max_calls') !~ '^[1-9][0-9]{0,17}$'
       OR pg_catalog.jsonb_typeof(payload->'max_spend_minor') IS DISTINCT FROM 'number' OR (payload->>'max_spend_minor') !~ '^(0|[1-9][0-9]{0,15})$'
       OR coalesce(payload->>'currency','') !~ '^[A-Z]{3}$'
       OR (payload->>'not_before') !~ '^[0-9]{1,12}$' OR (payload->>'expires_at') !~ '^[0-9]{1,12}$'
       OR coalesce(payload->>'max_hops','') !~ '^[0-9]{1,4}$'
       OR coalesce(payload->>'issuer','') = '' OR coalesce(payload->>'delegatee','') = '' THEN
      RAISE EXCEPTION 'adae:malformed_chain delegation % payload fields or zero call ceiling', idx USING ERRCODE='22023';
    END IF;
    IF idx = 0 THEN
      IF payload->'parent_digest' IS DISTINCT FROM 'null'::jsonb THEN
        RAISE EXCEPTION 'adae:chain_linkage root delegation names a parent' USING ERRCODE='P0001';
      END IF;
    ELSE
      IF payload->>'parent_digest' IS DISTINCT FROM parent_digest
         OR payload->>'issuer' IS DISTINCT FROM parent->>'delegatee'
         OR payload->>'root_id' IS DISTINCT FROM parent->>'root_id' THEN
        RAISE EXCEPTION 'adae:chain_linkage delegation % does not bind its parent', idx USING ERRCODE='P0001';
      END IF;
      IF (payload->>'max_calls')::bigint > (parent->>'max_calls')::bigint
         OR (payload->>'max_spend_minor')::numeric > (parent->>'max_spend_minor')::numeric
         OR (payload->>'not_before')::bigint < (parent->>'not_before')::bigint
         OR (payload->>'expires_at')::bigint > (parent->>'expires_at')::bigint
         OR (payload->>'max_hops')::bigint > (parent->>'max_hops')::bigint
         OR payload->>'currency' IS DISTINCT FROM parent->>'currency' THEN
        RAISE EXCEPTION 'adae:attenuation_violation delegation % widens its parent', idx USING ERRCODE='P0001';
      END IF;
    END IF;
    nbf_max := GREATEST(nbf_max, (payload->>'not_before')::bigint);
    exp_min := CASE WHEN exp_min IS NULL THEN (payload->>'expires_at')::bigint
                    ELSE LEAST(exp_min, (payload->>'expires_at')::bigint) END;
    chain_digests := chain_digests || digest_now;
    parent_digest := digest_now;
    parent := payload;
    idx := idx + 1;
  END LOOP;
  terminal := parent;
  IF pg_catalog.floor(extract(epoch FROM v_now))::bigint < nbf_max
     OR pg_catalog.floor(extract(epoch FROM v_now))::bigint >= exp_min THEN
    RAISE EXCEPTION 'adae:delegation_expired delegation chain is outside its validity interval' USING ERRCODE='P0001';
  END IF;

  -- Terminal binding of the single action.
  IF coalesce(v_action->>'jti','') = '' OR pg_catalog.length(v_action->>'jti') > 256
     OR coalesce(v_action->>'action_digest','') !~ '^[0-9a-f]{64}$'
     OR v_action->>'delegation_digest' IS DISTINCT FROM chain_digests[chain_len]
     OR v_action->>'agent_id' IS DISTINCT FROM terminal->>'delegatee' THEN
    RAISE EXCEPTION 'adae:terminal_binding action is not bound to the terminal delegation and delegatee'
      USING ERRCODE='P0001';
  END IF;
  IF NOT (terminal->'actions' ? (v_action->>'action'))
     OR NOT (terminal->'resources' ? (v_action->>'resource'))
     OR NOT (terminal->'audience' ? (v_action->>'audience')) THEN
    RAISE EXCEPTION 'adae:scope_violation action, resource or audience outside the terminal delegation'
      USING ERRCODE='P0001';
  END IF;
  -- Strict integer amounts: reject 0.4, -1, 1.0, strings, booleans.
  IF v_action ? 'amount_minor' AND v_action->'amount_minor' IS DISTINCT FROM 'null'::jsonb THEN
    amount_text := v_action->>'amount_minor';
    IF pg_catalog.jsonb_typeof(v_action->'amount_minor') IS DISTINCT FROM 'number'
       OR amount_text !~ '^(0|[1-9][0-9]{0,23})$' THEN
      RAISE EXCEPTION 'adae:invalid_amount amount_minor must be a non-negative JSON integer' USING ERRCODE='22023';
    END IF;
    amount := amount_text::numeric;
  ELSE
    amount := 0;
  END IF;
  IF amount > 0 AND v_action->>'currency' IS DISTINCT FROM terminal->>'currency' THEN
    RAISE EXCEPTION 'adae:currency_mismatch action currency differs from the delegated currency' USING ERRCODE='P0001';
  END IF;

  -- Revocation of every dependency: delegations, principals, keys (derived
  -- here) plus extra subjects (root key, workload/executor, transport peer).
  subjects := public.ada_chain_revocation_subjects_v1(v_chain)
              || public.ada_principal_subject_digest_v1(v_consumer);
  IF p_request ? 'extra_subjects' THEN
    IF pg_catalog.jsonb_typeof(p_request->'extra_subjects') IS DISTINCT FROM 'array'
       OR pg_catalog.jsonb_array_length(p_request->'extra_subjects') > 64 THEN
      RAISE EXCEPTION 'adae:malformed_request extra_subjects must be a short array' USING ERRCODE='22023';
    END IF;
    FOR extra IN SELECT value FROM pg_catalog.jsonb_array_elements_text(p_request->'extra_subjects') x(value)
    LOOP
      IF extra !~ '^(sha256:)?[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'adae:malformed_request extra subject digest' USING ERRCODE='22023';
      END IF;
      subjects := subjects || extra;
    END LOOP;
  END IF;
  subjects := ARRAY(SELECT DISTINCT s FROM pg_catalog.unnest(subjects) u(s) ORDER BY s);
  IF EXISTS (
       SELECT 1 FROM public.ada_revocation_events e
        WHERE e.tenant_id=v_tenant AND e.revoked_digest = ANY(subjects) AND e.effective_at <= v_now)
     OR EXISTS (
       SELECT 1 FROM public.ada_revocations r
        WHERE r.tenant_id=v_tenant AND r.effective_at <= v_now
          AND (r.subject_digest = ANY(subjects) OR pg_catalog.regexp_replace(r.subject_digest,'^sha256:','') = ANY(subjects))) THEN
    RAISE EXCEPTION 'adae:revoked a delegation, key, principal or workload this request depends on is revoked'
      USING ERRCODE='P0001';
  END IF;

  -- One-time nonce; everything below commits or rolls back together.
  INSERT INTO public.ada_request_nonces(tenant_id,nonce,expires_at) VALUES (v_tenant,v_nonce,v_nonce_expires);

  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    v_tenant::text||'|'||(v_action->>'agent_id')||'|'||(v_action->>'delegation_digest'),0));

  SELECT a.action_digest INTO chain_head FROM public.ada_accepted_actions a
   WHERE a.tenant_id=v_tenant AND a.agent_id=v_action->>'agent_id'
     AND a.delegation_digest=v_action->>'delegation_digest'
   ORDER BY a.sequence_id DESC LIMIT 1 FOR UPDATE;
  IF v_action->>'previous_action_digest' IS DISTINCT FROM chain_head THEN
    RAISE EXCEPTION 'adae:chain_head_moved action receipt does not extend durable chain head' USING ERRCODE='P0001';
  END IF;
  INSERT INTO public.ada_accepted_actions(
    tenant_id,action_jti,action_digest,agent_id,delegation_digest,previous_action_digest,accepted_at
  ) VALUES (v_tenant, v_action->>'jti', v_action->>'action_digest', v_action->>'agent_id',
            v_action->>'delegation_digest', chain_head, v_now);

  -- Budgets: ceilings come only from the signed payloads. Rows first created
  -- by the legacy v3 path may carry caller-chosen ceilings; those stored
  -- values are ignored here, so pre-registration can no longer poison them.
  FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(v_chain) x(value) ORDER BY value->>'delegation_digest'
  LOOP
    payload := (item->>'envelope_canonical')::jsonb->'payload';
    signed_calls := (payload->>'max_calls')::bigint;
    signed_spend := (payload->>'max_spend_minor')::numeric;
    signed_currency := payload->>'currency';
    INSERT INTO public.ada_delegation_usage(
      tenant_id,delegation_digest,calls,spend_minor,currency,updated_at,max_calls,max_spend_minor
    ) VALUES (v_tenant, item->>'delegation_digest', 0, 0, signed_currency, v_now, signed_calls, signed_spend)
    ON CONFLICT (tenant_id,delegation_digest) DO NOTHING;
    SELECT u.calls, u.spend_minor, u.currency INTO usage_row
      FROM public.ada_delegation_usage u
     WHERE u.tenant_id=v_tenant AND u.delegation_digest=item->>'delegation_digest' FOR UPDATE;
    calls_now := usage_row.calls; spend_now := usage_row.spend_minor;
    IF calls_now + 1 > signed_calls THEN
      RAISE EXCEPTION 'adae:call_ceiling_exceeded signed delegation max_calls ceiling exceeded' USING ERRCODE='P0001';
    END IF;
    IF spend_now + amount > signed_spend THEN
      RAISE EXCEPTION 'adae:spend_ceiling_exceeded signed delegation max_spend_minor ceiling exceeded' USING ERRCODE='P0001';
    END IF;
    IF usage_row.currency IS NOT NULL AND usage_row.currency IS DISTINCT FROM signed_currency THEN
      RAISE EXCEPTION 'adae:currency_mismatch durable usage currency differs from the signed delegation' USING ERRCODE='P0001';
    END IF;
    UPDATE public.ada_delegation_usage
       SET calls=calls_now+1, spend_minor=spend_now+amount,
           currency=coalesce(currency, signed_currency), updated_at=v_now
     WHERE tenant_id=v_tenant AND delegation_digest=item->>'delegation_digest';
  END LOOP;

  IF coalesce(v_verification->>'bundle_digest','') = '' OR coalesce(v_verification->>'profile_version','') = ''
     OR coalesce(v_verification->>'trust_policy_version','') = '' OR coalesce(v_verification->>'result_digest','') = ''
     OR pg_catalog.jsonb_typeof(v_verification->'result_json') IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION 'adae:malformed_request verification record incomplete' USING ERRCODE='22023';
  END IF;
  INSERT INTO public.ada_verification_results(
    tenant_id,bundle_digest,profile_version,trust_policy_version,result_digest,result_json,verified_at
  ) VALUES (
    v_tenant,
    CASE WHEN v_verification->>'bundle_digest' ~ '^[0-9a-f]{64}$' THEN 'sha256:'||(v_verification->>'bundle_digest')
         ELSE v_verification->>'bundle_digest' END,
    v_verification->>'profile_version', v_verification->>'trust_policy_version',
    CASE WHEN v_verification->>'result_digest' ~ '^[0-9a-f]{64}$' THEN 'sha256:'||(v_verification->>'result_digest')
         ELSE v_verification->>'result_digest' END,
    v_verification->'result_json', v_now
  );

  INSERT INTO public.ada_action_receipt_bindings(
    tenant_id,action_jti,action_digest,chain_digests,subject_digests,
    delegation_not_before,delegation_not_after,execute_before,accepted_epoch,consumer_id,request_profile,created_at
  ) VALUES (
    v_tenant, v_action->>'jti', v_action->>'action_digest', chain_digests, subjects,
    pg_catalog.to_timestamp(nbf_max), pg_catalog.to_timestamp(exp_min),
    LEAST(v_now + pg_catalog.make_interval(secs => v_execute_within), pg_catalog.to_timestamp(exp_min)),
    head_epoch, v_consumer, v_profile, v_now
  );

  RETURN pg_catalog.jsonb_build_object(
    'accepted_actions', 1,
    'delegation_nodes_accounted', chain_len,
    'nonce_consumed', true,
    'committed_at', v_now,
    'accepted_epoch', head_epoch,
    'delegation_not_after', pg_catalog.to_timestamp(exp_min),
    'execute_before', LEAST(v_now + pg_catalog.make_interval(secs => v_execute_within), pg_catalog.to_timestamp(exp_min)),
    'subject_count', pg_catalog.cardinality(subjects)
  );
EXCEPTION WHEN unique_violation THEN
  RAISE EXCEPTION 'adae:replay nonce or action receipt already accepted' USING ERRCODE='23505';
END;
$function$;

REVOKE ALL ON FUNCTION public.ada_accept_action_v4(jsonb) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ada_accept_action_v4(jsonb) TO service_role;
COMMENT ON FUNCTION public.ada_accept_action_v4(jsonb)
  IS 'Single hardened acceptance path: recomputes delegation digests from signed envelopes, enforces attenuation, signed ceilings, expiry, identity/key/delegation revocation and the per-request revocation epoch under the tenant revocation lock.';
