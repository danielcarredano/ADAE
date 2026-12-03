-- ADAE durable revocation consumer registry, delivery outbox, retries and health.
-- Evidence rows remain append-only. The mutable work queue is changed only by
-- narrowly scoped SECURITY DEFINER RPCs; service_role receives no direct DML.

CREATE TABLE public.ada_revocation_consumers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  consumer_id text NOT NULL CHECK (length(consumer_id) BETWEEN 1 AND 512),
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 128),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','revoked')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, consumer_id)
);

CREATE TABLE public.ada_revocation_consumer_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  consumer_id text NOT NULL,
  key_id text NOT NULL CHECK (length(key_id) BETWEEN 1 AND 512),
  public_jwk jsonb NOT NULL CHECK (
    jsonb_typeof(public_jwk)='object'
    AND public_jwk->>'kty'='OKP'
    AND public_jwk->>'crv'='Ed25519'
    AND public_jwk->>'alg'='EdDSA'
    AND public_jwk->>'kid'=key_id
    AND coalesce(public_jwk->>'x','') ~ '^[A-Za-z0-9_-]{43}$'
    AND NOT (public_jwk ? 'd')
  ),
  jwk_thumbprint text NOT NULL CHECK (jwk_thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired','revoked')),
  valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
  valid_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, consumer_id, key_id),
  UNIQUE (tenant_id, consumer_id, jwk_thumbprint),
  FOREIGN KEY (tenant_id, consumer_id)
    REFERENCES public.ada_revocation_consumers(tenant_id, consumer_id),
  CHECK (valid_until IS NULL OR valid_until > valid_from)
);

CREATE TABLE public.ada_revocation_delivery_outbox (
  delivery_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  event_digest text NOT NULL CHECK (event_digest ~ '^[0-9a-f]{64}$'),
  consumer_id text NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','in_flight','delivered','dead_letter')),
  attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_attempts integer NOT NULL DEFAULT 12 CHECK (max_attempts BETWEEN 1 AND 100),
  next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  lease_until timestamptz,
  worker_id text CHECK (worker_id IS NULL OR length(worker_id) BETWEEN 1 AND 128),
  last_attempt_at timestamptz,
  delivered_at timestamptz,
  dead_letter_at timestamptz,
  last_error_code text CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
  last_error_digest text CHECK (last_error_digest IS NULL OR last_error_digest ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, event_digest, consumer_id),
  FOREIGN KEY (tenant_id, event_digest)
    REFERENCES public.ada_revocation_events(tenant_id, event_digest),
  FOREIGN KEY (tenant_id, consumer_id)
    REFERENCES public.ada_revocation_consumers(tenant_id, consumer_id),
  CHECK (
    (status='in_flight' AND lease_until IS NOT NULL AND worker_id IS NOT NULL)
    OR (status<>'in_flight' AND lease_until IS NULL AND worker_id IS NULL)
  ),
  CHECK ((status='delivered') = (delivered_at IS NOT NULL)),
  CHECK ((status='dead_letter') = (dead_letter_at IS NOT NULL))
);

CREATE TABLE public.ada_revocation_delivery_attempts (
  attempt_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  delivery_id uuid NOT NULL REFERENCES public.ada_revocation_delivery_outbox(delivery_id),
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  consumer_id text NOT NULL,
  event_digest text NOT NULL CHECK (event_digest ~ '^[0-9a-f]{64}$'),
  attempt_number integer NOT NULL CHECK (attempt_number >= 0),
  worker_id text NOT NULL CHECK (length(worker_id) BETWEEN 1 AND 128),
  outcome text NOT NULL CHECK (outcome IN ('claimed','delivered','retry_scheduled','dead_lettered','lease_expired','manual_requeue')),
  error_code text CHECK (error_code IS NULL OR error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
  error_digest text CHECK (error_digest IS NULL OR error_digest ~ '^[0-9a-f]{64}$'),
  retry_after_seconds integer CHECK (retry_after_seconds IS NULL OR retry_after_seconds BETWEEN 0 AND 86400),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (tenant_id, consumer_id)
    REFERENCES public.ada_revocation_consumers(tenant_id, consumer_id)
);

CREATE INDEX ada_revocation_outbox_due_idx
  ON public.ada_revocation_delivery_outbox(tenant_id, consumer_id, next_attempt_at, created_at)
  WHERE status='pending';
CREATE INDEX ada_revocation_outbox_expired_lease_idx
  ON public.ada_revocation_delivery_outbox(tenant_id, consumer_id, lease_until)
  WHERE status='in_flight';
CREATE INDEX ada_revocation_outbox_dead_letter_idx
  ON public.ada_revocation_delivery_outbox(tenant_id, consumer_id, dead_letter_at DESC)
  WHERE status='dead_letter';
CREATE INDEX ada_revocation_attempts_delivery_idx
  ON public.ada_revocation_delivery_attempts(delivery_id, created_at DESC);

-- Membership-based reads; workers can inspect but cannot mutate queue or registry.
DO $policies$
DECLARE table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'ada_revocation_consumers','ada_revocation_consumer_keys',
    'ada_revocation_delivery_outbox','ada_revocation_delivery_attempts'
  ] LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', table_name);
    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', table_name || '_tenant_members_read', table_name);
    EXECUTE format(
      'CREATE POLICY %I ON public.%I FOR SELECT TO authenticated USING (EXISTS (SELECT 1 FROM public.ada_tenant_memberships m WHERE m.tenant_id=%I.tenant_id AND m.user_id=(SELECT auth.uid())))',
      table_name || '_tenant_members_read', table_name, table_name
    );
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC,anon,authenticated,service_role', table_name);
    EXECUTE format('GRANT SELECT ON TABLE public.%I TO authenticated,service_role', table_name);
  END LOOP;
END
$policies$;

CREATE OR REPLACE FUNCTION public.ada_seed_revocation_delivery_outbox_v1()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog','public','pg_temp'
AS $function$
BEGIN
  INSERT INTO public.ada_revocation_delivery_outbox(tenant_id,event_digest,consumer_id)
  SELECT NEW.tenant_id,NEW.event_digest,c.consumer_id
  FROM public.ada_revocation_consumers c
  WHERE c.tenant_id=NEW.tenant_id AND c.status='active'
    AND NOT EXISTS (
      SELECT 1 FROM public.ada_revocation_delivery_acks a
      WHERE a.tenant_id=NEW.tenant_id AND a.event_digest=NEW.event_digest
        AND a.consumer_id=c.consumer_id
    )
  ON CONFLICT (tenant_id,event_digest,consumer_id) DO NOTHING;
  RETURN NEW;
END;
$function$;

REVOKE ALL ON FUNCTION public.ada_seed_revocation_delivery_outbox_v1() FROM PUBLIC,anon,authenticated,service_role;
DROP TRIGGER IF EXISTS ada_revocation_event_seed_outbox ON public.ada_revocation_events;
CREATE TRIGGER ada_revocation_event_seed_outbox
AFTER INSERT ON public.ada_revocation_events
FOR EACH ROW EXECUTE FUNCTION public.ada_seed_revocation_delivery_outbox_v1();

CREATE OR REPLACE FUNCTION public.ada_register_revocation_consumer_v1(
  p_tenant_id uuid, p_consumer_id text, p_display_name text,
  p_key_id text, p_public_jwk jsonb, p_jwk_thumbprint text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog','public','pg_temp'
AS $function$
DECLARE consumer_pk uuid; existing_thumb text;
BEGIN
  IF p_tenant_id IS NULL
     OR coalesce(length(p_consumer_id),0) NOT BETWEEN 1 AND 512
     OR coalesce(length(p_display_name),0) NOT BETWEEN 1 AND 128
     OR coalesce(length(p_key_id),0) NOT BETWEEN 1 AND 512
     OR coalesce(p_jwk_thumbprint,'') !~ '^[A-Za-z0-9_-]{43}$'
     OR jsonb_typeof(p_public_jwk) IS DISTINCT FROM 'object'
     OR p_public_jwk->>'kty'<>'OKP' OR p_public_jwk->>'crv'<>'Ed25519'
     OR p_public_jwk->>'alg'<>'EdDSA' OR p_public_jwk->>'kid'<>p_key_id
     OR coalesce(p_public_jwk->>'x','') !~ '^[A-Za-z0-9_-]{43}$'
     OR p_public_jwk ? 'd' THEN
    RAISE EXCEPTION 'invalid public Ed25519 consumer registration' USING ERRCODE='22023';
  END IF;
  INSERT INTO public.ada_revocation_consumers(tenant_id,consumer_id,display_name)
  VALUES(p_tenant_id,p_consumer_id,p_display_name)
  ON CONFLICT(tenant_id,consumer_id) DO UPDATE
    SET display_name=EXCLUDED.display_name,updated_at=clock_timestamp()
  RETURNING id INTO consumer_pk;

  INSERT INTO public.ada_revocation_consumer_keys(
    tenant_id,consumer_id,key_id,public_jwk,jwk_thumbprint
  ) VALUES(p_tenant_id,p_consumer_id,p_key_id,p_public_jwk,p_jwk_thumbprint)
  ON CONFLICT(tenant_id,consumer_id,key_id) DO NOTHING;
  SELECT jwk_thumbprint INTO existing_thumb
  FROM public.ada_revocation_consumer_keys
  WHERE tenant_id=p_tenant_id AND consumer_id=p_consumer_id AND key_id=p_key_id;
  IF existing_thumb IS DISTINCT FROM p_jwk_thumbprint THEN
    RAISE EXCEPTION 'consumer key ID is already bound to a different public key' USING ERRCODE='23505';
  END IF;

  -- Registration backfills prior events, making new consumers immediately
  -- accountable for the tenant's current revocation head.
  INSERT INTO public.ada_revocation_delivery_outbox(
    tenant_id,event_digest,consumer_id,status,delivered_at
  )
  SELECT e.tenant_id,e.event_digest,p_consumer_id,
         CASE WHEN a.id IS NULL THEN 'pending' ELSE 'delivered' END,
         a.received_at
  FROM public.ada_revocation_events e
  LEFT JOIN public.ada_revocation_delivery_acks a
    ON a.tenant_id=e.tenant_id AND a.event_digest=e.event_digest
   AND a.consumer_id=p_consumer_id
  WHERE e.tenant_id=p_tenant_id
  ON CONFLICT(tenant_id,event_digest,consumer_id) DO NOTHING;
  RETURN consumer_pk;
END;
$function$;

CREATE OR REPLACE FUNCTION public.ada_set_revocation_consumer_status_v1(
  p_tenant_id uuid, p_consumer_id text, p_status text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog','public','pg_temp'
AS $function$
DECLARE current_status text;
BEGIN
  IF p_status NOT IN ('active','suspended','revoked') THEN
    RAISE EXCEPTION 'invalid consumer status' USING ERRCODE='22023';
  END IF;
  SELECT status INTO current_status
  FROM public.ada_revocation_consumers
  WHERE tenant_id=p_tenant_id AND consumer_id=p_consumer_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'revocation consumer not found' USING ERRCODE='P0002'; END IF;
  IF current_status='revoked' AND p_status<>'revoked' THEN
    RAISE EXCEPTION 'revoked consumer identities are terminal; register a new consumer ID'
      USING ERRCODE='23514';
  END IF;
  UPDATE public.ada_revocation_consumers
  SET status=p_status,updated_at=clock_timestamp()
  WHERE tenant_id=p_tenant_id AND consumer_id=p_consumer_id;
  IF p_status='revoked' THEN
    UPDATE public.ada_revocation_consumer_keys
    SET status='revoked'
    WHERE tenant_id=p_tenant_id AND consumer_id=p_consumer_id AND status<>'revoked';
  ELSIF p_status='active' THEN
    INSERT INTO public.ada_revocation_delivery_outbox(
      tenant_id,event_digest,consumer_id,status,delivered_at
    )
    SELECT e.tenant_id,e.event_digest,p_consumer_id,
           CASE WHEN a.id IS NULL THEN 'pending' ELSE 'delivered' END,
           a.received_at
    FROM public.ada_revocation_events e
    LEFT JOIN public.ada_revocation_delivery_acks a
      ON a.tenant_id=e.tenant_id AND a.event_digest=e.event_digest
     AND a.consumer_id=p_consumer_id
    WHERE e.tenant_id=p_tenant_id
    ON CONFLICT(tenant_id,event_digest,consumer_id) DO NOTHING;
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION public.ada_set_revocation_consumer_key_status_v1(
  p_tenant_id uuid, p_consumer_id text, p_key_id text, p_status text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog','public','pg_temp'
AS $function$
DECLARE current_status text;
BEGIN
  IF p_status NOT IN ('active','retired','revoked') THEN
    RAISE EXCEPTION 'invalid consumer key status' USING ERRCODE='22023';
  END IF;
  SELECT status INTO current_status
  FROM public.ada_revocation_consumer_keys
  WHERE tenant_id=p_tenant_id AND consumer_id=p_consumer_id AND key_id=p_key_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'revocation consumer key not found' USING ERRCODE='P0002'; END IF;
  IF current_status='revoked' AND p_status<>'revoked' THEN
    RAISE EXCEPTION 'revoked consumer keys are terminal; register a new key ID'
      USING ERRCODE='23514';
  END IF;
  UPDATE public.ada_revocation_consumer_keys
  SET status=p_status
  WHERE tenant_id=p_tenant_id AND consumer_id=p_consumer_id AND key_id=p_key_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.ada_claim_revocation_deliveries_v1(
  p_tenant_id uuid, p_consumer_id text, p_worker_id text,
  p_batch_size integer DEFAULT 50, p_lease_seconds integer DEFAULT 60
) RETURNS TABLE(
  delivery_id uuid, tenant_id text, consumer_id text, epoch bigint,
  revoked_digest text, reason_code text, effective_at timestamptz,
  event_digest text, previous_epoch_digest text, signed_event text,
  created_at timestamptz, attempt_count integer, lease_until timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog','public','pg_temp'
AS $function$
DECLARE now_at timestamptz := clock_timestamp();
BEGIN
  IF p_tenant_id IS NULL OR coalesce(length(p_consumer_id),0) NOT BETWEEN 1 AND 512
     OR coalesce(length(p_worker_id),0) NOT BETWEEN 1 AND 128
     OR p_batch_size NOT BETWEEN 1 AND 1000 OR p_lease_seconds NOT BETWEEN 1 AND 3600 THEN
    RAISE EXCEPTION 'invalid revocation claim parameters' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.ada_revocation_consumers c
    WHERE c.tenant_id=p_tenant_id AND c.consumer_id=p_consumer_id AND c.status='active'
  ) THEN
    RAISE EXCEPTION 'revocation consumer is not active' USING ERRCODE='P0001';
  END IF;
  RETURN QUERY
  WITH exhausted_candidates AS (
    SELECT o.delivery_id
    FROM public.ada_revocation_delivery_outbox o
    WHERE o.tenant_id=p_tenant_id AND o.consumer_id=p_consumer_id
      AND o.status='in_flight' AND o.lease_until<=now_at
      AND o.attempt_count>=o.max_attempts
    FOR UPDATE OF o SKIP LOCKED
  ), exhausted AS (
    UPDATE public.ada_revocation_delivery_outbox o
    SET status='dead_letter',dead_letter_at=now_at,lease_until=NULL,worker_id=NULL,
        last_error_code='lease_expired',updated_at=now_at
    FROM exhausted_candidates c
    WHERE o.delivery_id=c.delivery_id
    RETURNING o.delivery_id,o.tenant_id,o.consumer_id,o.event_digest,o.attempt_count
  ), exhausted_log AS (
    INSERT INTO public.ada_revocation_delivery_attempts AS attempt_row(
      delivery_id,tenant_id,consumer_id,event_digest,attempt_number,worker_id,
      outcome,error_code
    ) SELECT x.delivery_id,x.tenant_id,x.consumer_id,x.event_digest,x.attempt_count,
             'lease-expiry-reaper','dead_lettered','lease_expired'
      FROM exhausted x RETURNING attempt_row.delivery_id
  ), candidates AS (
    SELECT o.delivery_id
    FROM public.ada_revocation_delivery_outbox o
    JOIN public.ada_revocation_events e
      ON e.tenant_id=o.tenant_id AND e.event_digest=o.event_digest
    WHERE o.tenant_id=p_tenant_id AND o.consumer_id=p_consumer_id
      AND o.attempt_count<o.max_attempts
      AND ((o.status='pending' AND o.next_attempt_at<=now_at)
        OR (o.status='in_flight' AND o.lease_until<=now_at))
      AND NOT EXISTS (
        SELECT 1
        FROM public.ada_revocation_delivery_outbox prior
        JOIN public.ada_revocation_events prior_event
          ON prior_event.tenant_id=prior.tenant_id
         AND prior_event.event_digest=prior.event_digest
        WHERE prior.tenant_id=o.tenant_id
          AND prior.consumer_id=o.consumer_id
          AND prior_event.epoch<e.epoch
          AND prior.status<>'delivered'
      )
    ORDER BY e.epoch,o.created_at
    FOR UPDATE OF o SKIP LOCKED
    LIMIT p_batch_size
  ), claimed AS (
    UPDATE public.ada_revocation_delivery_outbox o
    SET status='in_flight',attempt_count=o.attempt_count+1,
        worker_id=p_worker_id,lease_until=now_at+make_interval(secs=>p_lease_seconds),
        last_attempt_at=now_at,updated_at=now_at
    FROM candidates c WHERE o.delivery_id=c.delivery_id
    RETURNING o.delivery_id,o.tenant_id,o.consumer_id,o.event_digest,o.attempt_count,o.lease_until
  ), attempt_log AS (
    INSERT INTO public.ada_revocation_delivery_attempts AS attempt_row(
      delivery_id,tenant_id,consumer_id,event_digest,attempt_number,worker_id,outcome
    ) SELECT c.delivery_id,c.tenant_id,c.consumer_id,c.event_digest,c.attempt_count,p_worker_id,'claimed'
      FROM claimed c RETURNING attempt_row.delivery_id
  )
  SELECT c.delivery_id,c.tenant_id::text,c.consumer_id,e.epoch,e.revoked_digest,
         e.reason_code,e.effective_at,e.event_digest,ep.previous_epoch_digest,
         e.signed_event,e.created_at,c.attempt_count,c.lease_until
  FROM claimed c
  JOIN public.ada_revocation_events e ON e.tenant_id=c.tenant_id AND e.event_digest=c.event_digest
  JOIN public.ada_revocation_epochs ep ON ep.tenant_id=e.tenant_id AND ep.epoch=e.epoch AND ep.event_digest=e.event_digest
  JOIN attempt_log al ON al.delivery_id=c.delivery_id
  ORDER BY e.epoch;
END;
$function$;

CREATE OR REPLACE FUNCTION public.ada_complete_revocation_delivery_v1(
  p_tenant_id uuid, p_delivery_id uuid, p_worker_id text,
  p_consumer_id text, p_event_digest text, p_consumer_epoch bigint,
  p_ack_digest text, p_signed_ack text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog','public','pg_temp'
AS $function$
DECLARE d public.ada_revocation_delivery_outbox%ROWTYPE; event_epoch bigint; ack_id uuid;
BEGIN
  SELECT * INTO d FROM public.ada_revocation_delivery_outbox
  WHERE delivery_id=p_delivery_id AND tenant_id=p_tenant_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'revocation delivery outbox row not found' USING ERRCODE='P0002'; END IF;
  IF d.consumer_id IS DISTINCT FROM p_consumer_id
     OR d.event_digest IS DISTINCT FROM p_event_digest THEN
    RAISE EXCEPTION 'revocation delivery ID does not match the supplied consumer and event'
      USING ERRCODE='23514';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.ada_revocation_consumers c
    WHERE c.tenant_id=p_tenant_id AND c.consumer_id=p_consumer_id AND c.status='active'
  ) THEN
    RAISE EXCEPTION 'revocation consumer is not active' USING ERRCODE='P0001';
  END IF;
  IF d.status='delivered' THEN
    SELECT id INTO ack_id FROM public.ada_revocation_delivery_acks
    WHERE tenant_id=p_tenant_id AND event_digest=p_event_digest AND consumer_id=p_consumer_id;
    IF FOUND THEN RETURN ack_id; END IF;
  END IF;
  IF d.status<>'in_flight' OR d.worker_id IS DISTINCT FROM p_worker_id
     OR d.lease_until<clock_timestamp() OR d.consumer_id IS DISTINCT FROM p_consumer_id
     OR d.event_digest IS DISTINCT FROM p_event_digest THEN
    RAISE EXCEPTION 'revocation delivery lease is no longer owned by this worker' USING ERRCODE='40001';
  END IF;
  SELECT epoch INTO event_epoch FROM public.ada_revocation_events
  WHERE tenant_id=p_tenant_id AND event_digest=p_event_digest;
  IF event_epoch IS NULL OR event_epoch<>p_consumer_epoch
     OR coalesce(p_ack_digest,'') !~ '^[0-9a-f]{64}$'
     OR coalesce(length(p_signed_ack),0) NOT BETWEEN 16 AND 8192 THEN
    RAISE EXCEPTION 'revocation acknowledgement does not bind the claimed event and epoch' USING ERRCODE='23514';
  END IF;
  INSERT INTO public.ada_revocation_delivery_acks(
    tenant_id,event_digest,consumer_id,consumer_epoch,ack_digest,signed_ack
  ) VALUES(p_tenant_id,p_event_digest,p_consumer_id,p_consumer_epoch,p_ack_digest,p_signed_ack)
  RETURNING id INTO ack_id;
  UPDATE public.ada_revocation_delivery_outbox
  SET status='delivered',delivered_at=clock_timestamp(),lease_until=NULL,worker_id=NULL,
      last_error_code=NULL,last_error_digest=NULL,updated_at=clock_timestamp()
  WHERE delivery_id=p_delivery_id;
  INSERT INTO public.ada_revocation_delivery_attempts(
    delivery_id,tenant_id,consumer_id,event_digest,attempt_number,worker_id,outcome
  ) VALUES(p_delivery_id,p_tenant_id,p_consumer_id,p_event_digest,d.attempt_count,p_worker_id,'delivered');
  RETURN ack_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.ada_fail_revocation_delivery_v1(
  p_tenant_id uuid, p_delivery_id uuid, p_worker_id text,
  p_error_code text, p_error_digest text, p_retry_after_seconds integer,
  p_max_attempts integer DEFAULT 12
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog','public','pg_temp'
AS $function$
DECLARE d public.ada_revocation_delivery_outbox%ROWTYPE; outcome_value text; status_value text;
BEGIN
  SELECT * INTO d FROM public.ada_revocation_delivery_outbox
  WHERE delivery_id=p_delivery_id AND tenant_id=p_tenant_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'revocation delivery outbox row not found' USING ERRCODE='P0002'; END IF;
  IF d.status<>'in_flight' OR d.worker_id IS DISTINCT FROM p_worker_id
     OR d.lease_until<clock_timestamp() THEN
    RAISE EXCEPTION 'revocation delivery lease is no longer owned by this worker' USING ERRCODE='40001';
  END IF;
  IF coalesce(p_error_code,'') !~ '^[a-z][a-z0-9_]{0,63}$'
     OR coalesce(p_error_digest,'') !~ '^[0-9a-f]{64}$'
     OR p_retry_after_seconds NOT BETWEEN 1 AND 86400
     OR p_max_attempts NOT BETWEEN 1 AND 100 THEN
    RAISE EXCEPTION 'invalid revocation retry parameters' USING ERRCODE='22023';
  END IF;
  IF d.attempt_count>=least(p_max_attempts,d.max_attempts) THEN
    status_value:='dead_letter'; outcome_value:='dead_lettered';
  ELSE
    status_value:='pending'; outcome_value:='retry_scheduled';
  END IF;
  UPDATE public.ada_revocation_delivery_outbox
  SET status=status_value,
      next_attempt_at=CASE WHEN status_value='pending'
        THEN clock_timestamp()+make_interval(secs=>p_retry_after_seconds) ELSE next_attempt_at END,
      lease_until=NULL,worker_id=NULL,
      dead_letter_at=CASE WHEN status_value='dead_letter' THEN clock_timestamp() ELSE NULL END,
      last_error_code=p_error_code,last_error_digest=p_error_digest,updated_at=clock_timestamp()
  WHERE delivery_id=p_delivery_id;
  INSERT INTO public.ada_revocation_delivery_attempts(
    delivery_id,tenant_id,consumer_id,event_digest,attempt_number,worker_id,
    outcome,error_code,error_digest,retry_after_seconds
  ) VALUES(p_delivery_id,p_tenant_id,d.consumer_id,d.event_digest,d.attempt_count,
           p_worker_id,outcome_value,p_error_code,p_error_digest,
           CASE WHEN status_value='pending' THEN p_retry_after_seconds ELSE NULL END);
  RETURN status_value;
END;
$function$;

CREATE OR REPLACE FUNCTION public.ada_requeue_revocation_dead_letter_v1(
  p_tenant_id uuid, p_delivery_id uuid, p_operator_id text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog','public','pg_temp'
AS $function$
DECLARE d public.ada_revocation_delivery_outbox%ROWTYPE;
BEGIN
  SELECT * INTO d FROM public.ada_revocation_delivery_outbox
  WHERE delivery_id=p_delivery_id AND tenant_id=p_tenant_id FOR UPDATE;
  IF NOT FOUND OR d.status<>'dead_letter' THEN
    RAISE EXCEPTION 'dead-letter delivery not found' USING ERRCODE='P0002';
  END IF;
  IF coalesce(length(p_operator_id),0) NOT BETWEEN 1 AND 512 THEN
    RAISE EXCEPTION 'operator identity is required' USING ERRCODE='22023';
  END IF;
  UPDATE public.ada_revocation_delivery_outbox
  SET status='pending',attempt_count=0,max_attempts=12,next_attempt_at=clock_timestamp(),
      dead_letter_at=NULL,last_error_code=NULL,last_error_digest=NULL,updated_at=clock_timestamp()
  WHERE delivery_id=p_delivery_id;
  INSERT INTO public.ada_revocation_delivery_attempts(
    delivery_id,tenant_id,consumer_id,event_digest,attempt_number,worker_id,outcome
  ) VALUES(p_delivery_id,p_tenant_id,d.consumer_id,d.event_digest,0,
           'operator:'||p_operator_id,'manual_requeue');
END;
$function$;

CREATE OR REPLACE FUNCTION public.ada_revocation_delivery_health_v1(
  p_tenant_id uuid, p_consumer_id text DEFAULT NULL
) RETURNS TABLE(
  pending_count bigint, in_flight_count bigint, expired_lease_count bigint,
  delivered_count bigint, dead_letter_count bigint,
  oldest_pending_at timestamptz, next_attempt_at timestamptz, checked_at timestamptz
)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog','public','pg_temp'
AS $function$
  SELECT count(*) FILTER (WHERE o.status='pending'),
         count(*) FILTER (WHERE o.status='in_flight'),
         count(*) FILTER (WHERE o.status='in_flight' AND o.lease_until<=clock_timestamp()),
         count(*) FILTER (WHERE o.status='delivered'),
         count(*) FILTER (WHERE o.status='dead_letter'),
         min(o.created_at) FILTER (WHERE o.status='pending'),
         min(o.next_attempt_at) FILTER (WHERE o.status='pending'),
         clock_timestamp()
  FROM public.ada_revocation_delivery_outbox o
  WHERE o.tenant_id=p_tenant_id AND (p_consumer_id IS NULL OR o.consumer_id=p_consumer_id);
$function$;

-- The outbox is a work queue rather than immutable evidence; only the RPCs above
-- may change it. Attempt history itself is append-only.
CREATE OR REPLACE FUNCTION public.ada_reject_delivery_attempt_mutation()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog','public','pg_temp'
AS $function$
BEGIN
  RAISE EXCEPTION 'revocation delivery attempt history is append-only' USING ERRCODE='55000';
END;
$function$;
REVOKE ALL ON FUNCTION public.ada_reject_delivery_attempt_mutation() FROM PUBLIC,anon,authenticated,service_role;
CREATE TRIGGER ada_revocation_delivery_attempts_append_only
BEFORE UPDATE OR DELETE ON public.ada_revocation_delivery_attempts
FOR EACH ROW EXECUTE FUNCTION public.ada_reject_delivery_attempt_mutation();

-- These functions execute with the migration owner's rights. Runtime roles have
-- SELECT only; all registry, queue and acknowledgement mutations use RPCs.
REVOKE INSERT ON TABLE public.ada_revocation_delivery_acks FROM service_role;
REVOKE ALL ON FUNCTION public.ada_register_revocation_consumer_v1(uuid,text,text,text,jsonb,text) FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.ada_set_revocation_consumer_status_v1(uuid,text,text) FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.ada_set_revocation_consumer_key_status_v1(uuid,text,text,text) FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.ada_claim_revocation_deliveries_v1(uuid,text,text,integer,integer) FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.ada_complete_revocation_delivery_v1(uuid,uuid,text,text,text,bigint,text,text) FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.ada_fail_revocation_delivery_v1(uuid,uuid,text,text,text,integer,integer) FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.ada_requeue_revocation_dead_letter_v1(uuid,uuid,text) FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.ada_revocation_delivery_health_v1(uuid,text) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.ada_register_revocation_consumer_v1(uuid,text,text,text,jsonb,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_set_revocation_consumer_status_v1(uuid,text,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_set_revocation_consumer_key_status_v1(uuid,text,text,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_claim_revocation_deliveries_v1(uuid,text,text,integer,integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_complete_revocation_delivery_v1(uuid,uuid,text,text,text,bigint,text,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_fail_revocation_delivery_v1(uuid,uuid,text,text,text,integer,integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_requeue_revocation_dead_letter_v1(uuid,uuid,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_revocation_delivery_health_v1(uuid,text) TO service_role;

COMMENT ON TABLE public.ada_revocation_delivery_outbox IS
  'Mutable durable work queue for each tenant revocation event and registered consumer; only leased RPCs may mutate it.';
COMMENT ON TABLE public.ada_revocation_delivery_attempts IS
  'Append-only history of claims, successful delivery, retry scheduling, dead letters and operator requeues.';
COMMENT ON FUNCTION public.ada_claim_revocation_deliveries_v1(uuid,text,text,integer,integer) IS
  'Claims due work with FOR UPDATE SKIP LOCKED and a bounded lease; expired leases are eligible for recovery.';
COMMENT ON FUNCTION public.ada_complete_revocation_delivery_v1(uuid,uuid,text,text,text,bigint,text,text) IS
  'Atomically persists a verified exact-epoch acknowledgement and marks the leased outbox row delivered.';
COMMENT ON FUNCTION public.ada_fail_revocation_delivery_v1(uuid,uuid,text,text,text,integer,integer) IS
  'Schedules bounded retry with backoff or moves exhausted delivery to a dead-letter state.';
