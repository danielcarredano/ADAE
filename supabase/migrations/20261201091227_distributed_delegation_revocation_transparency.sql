-- ADAE distributed delegation, revocation propagation, and transparency persistence.
-- This migration is additive. It does not alter existing ADAE tables or live data.
-- Cryptographic verification remains in the trusted application/witness adapters;
-- PostgreSQL stores the exact signed evidence and enforces tenant/append-only rules.

CREATE TABLE public.ada_delegation_edges (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  parent_delegation_digest text NOT NULL CHECK (parent_delegation_digest ~ '^[0-9a-f]{64}$'),
  child_delegation_digest text NOT NULL CHECK (child_delegation_digest ~ '^[0-9a-f]{64}$'),
  parent_issuer text NOT NULL CHECK (length(parent_issuer) BETWEEN 1 AND 512),
  child_subject text NOT NULL CHECK (length(child_subject) BETWEEN 1 AND 512),
  edge_digest text NOT NULL CHECK (edge_digest ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK (parent_delegation_digest <> child_delegation_digest),
  UNIQUE (tenant_id, edge_digest),
  UNIQUE (tenant_id, parent_delegation_digest, child_delegation_digest)
);

CREATE TABLE public.ada_hop_receipts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  chain_digest text NOT NULL CHECK (chain_digest ~ '^[0-9a-f]{64}$'),
  hop_index integer NOT NULL CHECK (hop_index >= 0),
  delegation_digest text NOT NULL CHECK (delegation_digest ~ '^[0-9a-f]{64}$'),
  transport_peer_spiffe_id text NOT NULL CHECK (length(transport_peer_spiffe_id) BETWEEN 1 AND 2048),
  application_principal text NOT NULL CHECK (length(application_principal) BETWEEN 1 AND 2048),
  transport_connection_id text NOT NULL CHECK (length(transport_connection_id) BETWEEN 1 AND 512),
  binding_digest text NOT NULL CHECK (binding_digest ~ '^[0-9a-f]{64}$'),
  receipt_digest text NOT NULL CHECK (receipt_digest ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, chain_digest, hop_index),
  UNIQUE (tenant_id, receipt_digest)
);

CREATE TABLE public.ada_responsibility_bindings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  delegation_digest text NOT NULL CHECK (delegation_digest ~ '^[0-9a-f]{64}$'),
  statement_digest text NOT NULL CHECK (statement_digest ~ '^[0-9a-f]{64}$'),
  acceptance_digest text NOT NULL CHECK (acceptance_digest ~ '^[0-9a-f]{64}$'),
  delegator_key_id text NOT NULL CHECK (length(delegator_key_id) BETWEEN 1 AND 512),
  delegatee_key_id text NOT NULL CHECK (length(delegatee_key_id) BETWEEN 1 AND 512),
  terms_digest text NOT NULL CHECK (terms_digest ~ '^[0-9a-f]{64}$'),
  terms_version text NOT NULL CHECK (length(terms_version) BETWEEN 1 AND 128),
  statement_jws text NOT NULL CHECK (length(statement_jws) BETWEEN 16 AND 65536),
  acceptance_jws text NOT NULL CHECK (length(acceptance_jws) BETWEEN 16 AND 65536),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, delegation_digest, statement_digest),
  UNIQUE (tenant_id, acceptance_digest)
);

CREATE TABLE public.ada_revocation_epochs (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  epoch bigint NOT NULL CHECK (epoch > 0),
  event_digest text NOT NULL CHECK (event_digest ~ '^[0-9a-f]{64}$'),
  previous_epoch_digest text CHECK (previous_epoch_digest IS NULL OR previous_epoch_digest ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, epoch),
  UNIQUE (tenant_id, event_digest),
  UNIQUE (tenant_id, epoch, event_digest)
);

CREATE TABLE public.ada_revocation_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  epoch bigint NOT NULL,
  revoked_digest text NOT NULL CHECK (revoked_digest ~ '^[0-9a-f]{64}$'),
  reason_code text NOT NULL CHECK (reason_code ~ '^[a-z][a-z0-9_]{0,63}$'),
  effective_at timestamptz NOT NULL,
  event_digest text NOT NULL CHECK (event_digest ~ '^[0-9a-f]{64}$'),
  signed_event text NOT NULL CHECK (length(signed_event) BETWEEN 16 AND 65536),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, event_digest),
  UNIQUE (tenant_id, epoch),
  FOREIGN KEY (tenant_id, epoch, event_digest)
    REFERENCES public.ada_revocation_epochs(tenant_id, epoch, event_digest)
);

CREATE TABLE public.ada_revocation_delivery_acks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  event_digest text NOT NULL CHECK (event_digest ~ '^[0-9a-f]{64}$'),
  consumer_id text NOT NULL CHECK (length(consumer_id) BETWEEN 1 AND 512),
  consumer_epoch bigint NOT NULL CHECK (consumer_epoch > 0),
  ack_digest text NOT NULL CHECK (ack_digest ~ '^[0-9a-f]{64}$'),
  signed_ack text NOT NULL CHECK (length(signed_ack) BETWEEN 16 AND 65536),
  received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, event_digest, consumer_id),
  FOREIGN KEY (tenant_id, event_digest)
    REFERENCES public.ada_revocation_events(tenant_id, event_digest)
);

CREATE TABLE public.ada_merkle_leaves (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  leaf_index bigint NOT NULL CHECK (leaf_index >= 0),
  tree_size bigint NOT NULL CHECK (tree_size > 0),
  leaf_hash text NOT NULL CHECK (leaf_hash ~ '^[0-9a-f]{64}$'),
  record_kind text NOT NULL CHECK (length(record_kind) BETWEEN 1 AND 128),
  record_digest text NOT NULL CHECK (record_digest ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, leaf_index),
  UNIQUE (tenant_id, tree_size),
  CHECK (tree_size = leaf_index + 1)
);

CREATE TABLE public.ada_witness_checkpoints (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id),
  tree_size bigint NOT NULL CHECK (tree_size > 0),
  root_hash text NOT NULL CHECK (root_hash ~ '^[0-9a-f]{64}$'),
  previous_checkpoint_digest text CHECK (previous_checkpoint_digest IS NULL OR previous_checkpoint_digest ~ '^[0-9a-f]{64}$'),
  checkpoint_digest text NOT NULL CHECK (checkpoint_digest ~ '^[0-9a-f]{64}$'),
  witness_id text NOT NULL CHECK (length(witness_id) BETWEEN 1 AND 512),
  witness_key_id text NOT NULL CHECK (length(witness_key_id) BETWEEN 1 AND 512),
  signature text NOT NULL CHECK (length(signature) BETWEEN 16 AND 4096),
  signed_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, tree_size, witness_id),
  UNIQUE (tenant_id, checkpoint_digest, witness_id)
);

-- Append-only records: no UPDATE/DELETE path is granted, and triggers protect
-- against accidental mutation by privileged application roles.
DO $migration$
DECLARE table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'ada_delegation_edges', 'ada_hop_receipts', 'ada_responsibility_bindings',
    'ada_revocation_epochs', 'ada_revocation_events', 'ada_revocation_delivery_acks',
    'ada_merkle_leaves', 'ada_witness_checkpoints'
  ] LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS %I_append_only ON public.%I', table_name, table_name);
    EXECUTE format(
      'CREATE TRIGGER %I_append_only BEFORE UPDATE OR DELETE ON public.%I FOR EACH ROW EXECUTE FUNCTION public.ada_reject_immutable_ledger_mutation()',
      table_name, table_name
    );
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', table_name);
    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', table_name || '_tenant_members_read', table_name);
    EXECUTE format(
      'CREATE POLICY %I ON public.%I FOR SELECT TO authenticated USING (EXISTS (SELECT 1 FROM public.ada_tenant_memberships m WHERE m.tenant_id = %I.tenant_id AND m.user_id = (SELECT auth.uid())))',
      table_name || '_tenant_members_read', table_name, table_name
    );
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC, anon, authenticated, service_role', table_name);
    EXECUTE format('GRANT SELECT ON TABLE public.%I TO authenticated', table_name);
    EXECUTE format('GRANT SELECT ON TABLE public.%I TO service_role', table_name);
  END LOOP;
END
$migration$;

-- Trusted backend workers may append evidence records. Epoch/event writes are
-- only possible through the serialized RPC below, so clients cannot fork epochs.
GRANT INSERT ON TABLE public.ada_delegation_edges, public.ada_hop_receipts,
  public.ada_responsibility_bindings, public.ada_revocation_delivery_acks,
  public.ada_merkle_leaves, public.ada_witness_checkpoints TO service_role;

CREATE INDEX ada_delegation_edges_parent_idx
  ON public.ada_delegation_edges(tenant_id, parent_delegation_digest, created_at DESC);
CREATE INDEX ada_delegation_edges_child_idx
  ON public.ada_delegation_edges(tenant_id, child_delegation_digest, created_at DESC);
CREATE INDEX ada_hop_receipts_chain_idx
  ON public.ada_hop_receipts(tenant_id, chain_digest, hop_index);
CREATE INDEX ada_responsibility_bindings_delegation_idx
  ON public.ada_responsibility_bindings(tenant_id, delegation_digest, created_at DESC);
CREATE INDEX ada_revocation_events_subject_idx
  ON public.ada_revocation_events(tenant_id, revoked_digest, effective_at DESC);
CREATE INDEX ada_revocation_delivery_acks_consumer_idx
  ON public.ada_revocation_delivery_acks(tenant_id, consumer_id, consumer_epoch DESC);
CREATE INDEX ada_witness_checkpoints_latest_idx
  ON public.ada_witness_checkpoints(tenant_id, tree_size DESC, witness_id);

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
  inserted_at timestamptz := clock_timestamp();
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
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ada_append_revocation_event(uuid,bigint,text,text,timestamptz,text,text)
  TO service_role;

COMMENT ON FUNCTION public.ada_append_revocation_event(uuid,bigint,text,text,timestamptz,text,text)
  IS 'Atomically appends a tenant-scoped monotonic revocation epoch and event. The caller must verify the signed event before invoking this RPC.';
COMMENT ON TABLE public.ada_delegation_edges IS 'Append-only tenant-scoped parent-child delegation graph edges; digests are canonical evidence identifiers.';
COMMENT ON TABLE public.ada_hop_receipts IS 'Append-only evidence binding authenticated transport peers to verified application principals at each delegation hop.';
COMMENT ON TABLE public.ada_responsibility_bindings IS 'Append-only dual-signature responsibility statements and delegatee acceptance evidence.';
COMMENT ON TABLE public.ada_revocation_epochs IS 'Append-only tenant-wide monotonic revocation epoch chain.';
COMMENT ON TABLE public.ada_revocation_events IS 'Append-only signed revocation events linked to a tenant epoch.';
COMMENT ON TABLE public.ada_revocation_delivery_acks IS 'Append-only signed consumer acknowledgements for revocation propagation.';
COMMENT ON TABLE public.ada_merkle_leaves IS 'Append-only tenant-scoped Merkle transparency log leaves.';
COMMENT ON TABLE public.ada_witness_checkpoints IS 'Append-only witness signatures over tenant transparency checkpoints; signature and witness independence are verified outside PostgreSQL.';

-- Prevent graph cycles even when two workers attempt inverse edges concurrently.
CREATE OR REPLACE FUNCTION public.ada_guard_delegation_edge_cycle()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || ':ada-delegation-graph', 0));
  IF NEW.parent_delegation_digest = NEW.child_delegation_digest THEN
    RAISE EXCEPTION 'delegation edge cannot point to itself' USING ERRCODE = '23514';
  END IF;
  IF EXISTS (
    WITH RECURSIVE descendants(digest) AS (
      SELECT child_delegation_digest
      FROM public.ada_delegation_edges
      WHERE tenant_id = NEW.tenant_id AND parent_delegation_digest = NEW.child_delegation_digest
      UNION
      SELECT edge.child_delegation_digest
      FROM public.ada_delegation_edges edge
      JOIN descendants prior ON edge.parent_delegation_digest = prior.digest
      WHERE edge.tenant_id = NEW.tenant_id
    )
    SELECT 1 FROM descendants WHERE digest = NEW.parent_delegation_digest
  ) THEN
    RAISE EXCEPTION 'delegation edge would create a cycle' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;

CREATE TRIGGER ada_delegation_edges_cycle_guard
  BEFORE INSERT ON public.ada_delegation_edges
  FOR EACH ROW EXECUTE FUNCTION public.ada_guard_delegation_edge_cycle();

-- A consumer can acknowledge an event only after its durable epoch reaches it.
CREATE OR REPLACE FUNCTION public.ada_guard_revocation_delivery_ack()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE required_epoch bigint;
DECLARE current_epoch bigint;
BEGIN
  SELECT epoch INTO required_epoch
  FROM public.ada_revocation_events
  WHERE tenant_id = NEW.tenant_id AND event_digest = NEW.event_digest;
  IF required_epoch IS NULL THEN
    RAISE EXCEPTION 'revocation event does not exist for tenant' USING ERRCODE = '23503';
  END IF;
  SELECT max(epoch) INTO current_epoch
  FROM public.ada_revocation_epochs WHERE tenant_id = NEW.tenant_id;
  IF NEW.consumer_epoch < required_epoch OR NEW.consumer_epoch > coalesce(current_epoch, 0) THEN
    RAISE EXCEPTION 'consumer acknowledgement epoch is outside the durable tenant epoch range' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;

CREATE TRIGGER ada_revocation_delivery_acks_epoch_guard
  BEFORE INSERT ON public.ada_revocation_delivery_acks
  FOR EACH ROW EXECUTE FUNCTION public.ada_guard_revocation_delivery_ack();

-- Checkpoint chains are monotonic per tenant and witness identity.
CREATE OR REPLACE FUNCTION public.ada_guard_witness_checkpoint_chain()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE prior_size bigint;
DECLARE prior_digest text;
DECLARE available_tree_size bigint;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || ':' || NEW.witness_id || ':ada-witness', 0));
  SELECT coalesce(max(leaf_index) + 1, 0) INTO available_tree_size
  FROM public.ada_merkle_leaves WHERE tenant_id = NEW.tenant_id;
  IF NEW.tree_size > available_tree_size THEN
    RAISE EXCEPTION 'witness checkpoint tree size exceeds the durable leaf count' USING ERRCODE = '23514';
  END IF;
  SELECT tree_size, checkpoint_digest INTO prior_size, prior_digest
  FROM public.ada_witness_checkpoints
  WHERE tenant_id = NEW.tenant_id AND witness_id = NEW.witness_id
  ORDER BY tree_size DESC LIMIT 1;
  IF prior_size IS NULL THEN
    IF NEW.previous_checkpoint_digest IS NOT NULL THEN
      RAISE EXCEPTION 'first witness checkpoint cannot name a previous checkpoint' USING ERRCODE = '23514';
    END IF;
  ELSE
    IF NEW.tree_size <= prior_size OR NEW.previous_checkpoint_digest IS DISTINCT FROM prior_digest THEN
      RAISE EXCEPTION 'witness checkpoint must extend the prior checkpoint with a larger tree size' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

CREATE TRIGGER ada_witness_checkpoints_chain_guard
  BEFORE INSERT ON public.ada_witness_checkpoints
  FOR EACH ROW EXECUTE FUNCTION public.ada_guard_witness_checkpoint_chain();

-- Merkle leaf positions are allocated atomically; no worker may choose or fork an index.
CREATE OR REPLACE FUNCTION public.ada_append_merkle_leaf(
  p_tenant_id uuid,
  p_expected_tree_size bigint,
  p_leaf_hash text,
  p_record_kind text,
  p_record_digest text
) RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE current_size bigint := 0;
DECLARE next_index bigint;
DECLARE inserted_at timestamptz := clock_timestamp();
BEGIN
  IF p_tenant_id IS NULL OR p_expected_tree_size IS NULL OR p_expected_tree_size < 0
     OR coalesce(p_leaf_hash, '') !~ '^[0-9a-f]{64}$'
     OR coalesce(p_record_digest, '') !~ '^[0-9a-f]{64}$'
     OR coalesce(p_record_kind, '') = '' OR length(p_record_kind) > 128 THEN
    RAISE EXCEPTION 'invalid Merkle leaf fields' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id::text || ':ada-merkle-tree', 0));
  SELECT coalesce(max(leaf_index) + 1, 0) INTO current_size
  FROM public.ada_merkle_leaves WHERE tenant_id = p_tenant_id;
  IF p_expected_tree_size <> current_size THEN
    RAISE EXCEPTION 'stale Merkle tree size: expected %, current %', p_expected_tree_size, current_size
      USING ERRCODE = '40001';
  END IF;
  next_index := current_size;
  INSERT INTO public.ada_merkle_leaves(
    tenant_id, leaf_index, tree_size, leaf_hash, record_kind, record_digest, created_at
  ) VALUES (
    p_tenant_id, next_index, next_index + 1, p_leaf_hash, p_record_kind, p_record_digest, inserted_at
  );
  RETURN jsonb_build_object(
    'tenant_id', p_tenant_id, 'leaf_index', next_index, 'tree_size', next_index + 1,
    'leaf_hash', p_leaf_hash, 'created_at', inserted_at
  );
END;
$function$;

REVOKE INSERT ON TABLE public.ada_merkle_leaves FROM service_role;
REVOKE ALL ON FUNCTION public.ada_append_merkle_leaf(uuid,bigint,text,text,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ada_append_merkle_leaf(uuid,bigint,text,text,text)
  TO service_role;

REVOKE ALL ON FUNCTION public.ada_guard_delegation_edge_cycle() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_guard_revocation_delivery_ack() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_guard_witness_checkpoint_chain() FROM PUBLIC, anon, authenticated;

COMMENT ON FUNCTION public.ada_append_merkle_leaf(uuid,bigint,text,text,text)
  IS 'Atomically appends the next tenant Merkle leaf using an expected tree size; caller computes and verifies the domain-separated leaf hash.';
COMMENT ON FUNCTION public.ada_guard_delegation_edge_cycle()
  IS 'Serializes graph edge insertion per tenant and rejects delegation cycles.';
COMMENT ON FUNCTION public.ada_guard_revocation_delivery_ack()
  IS 'Rejects propagation acknowledgements whose durable consumer epoch has not reached the referenced revocation event.';
COMMENT ON FUNCTION public.ada_guard_witness_checkpoint_chain()
  IS 'Serializes checkpoint insertion per tenant/witness and enforces monotonic size and previous-checkpoint linkage.';
