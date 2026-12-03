BEGIN;
-- Both entry points already hold the revocation lock; also take it here for
-- direct backend inserts. A rejected trigger rolls back the complete transaction.
CREATE OR REPLACE FUNCTION public.ada_guard_receipt_authority_v1()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
DECLARE
  action jsonb;
  dependencies jsonb;
  ancestors jsonb;
  peer text;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || ':ada-revocation-epoch',0));
  IF TG_TABLE_NAME='ada_action_receipt_context' THEN
    action := NEW.action_record_json;
    ancestors := NEW.delegation_digests;
    IF action ? 'revocation_checkpoint' AND action->'revocation_checkpoint' IS DISTINCT FROM
       coalesce((SELECT jsonb_build_object('epoch',e.epoch,'event_digest',e.event_digest)
                 FROM public.ada_revocation_epochs e WHERE e.tenant_id=NEW.tenant_id
                 ORDER BY epoch DESC LIMIT 1), '{"epoch":0,"event_digest":null}'::jsonb) THEN
       RAISE EXCEPTION 'authorization revocation checkpoint has changed';
    END IF;
  ELSE
    SELECT action_record_json,delegation_digests INTO STRICT action,ancestors
      FROM public.ada_action_receipt_context WHERE tenant_id=NEW.tenant_id AND action_jti=NEW.action_jti;
    peer := action#>>'{attestation,binding,transport_peer_spiffe_id}';
    IF peer IS NOT NULL AND (jsonb_typeof(NEW.event_json->'peer_expires_at') IS DISTINCT FROM 'number'
       OR (NEW.event_json->>'peer_expires_at')::numeric<=extract(epoch FROM clock_timestamp())
       OR jsonb_typeof(NEW.event_json->'peer_dependencies') IS DISTINCT FROM 'array'
       OR NEW.event_json->'peer_dependencies'='[]'::jsonb) THEN
      RAISE EXCEPTION 'current peer credentials required';
    END IF;
    IF peer IS DISTINCT FROM (NEW.event_json->>'request_peer') THEN
      RAISE EXCEPTION 'execution peer differs from authorization peer';
    END IF;
  END IF;
  IF NOT (action ? 'attestation') THEN
    -- Signed v4 receipts without this extension have the native v4 binding.
    RETURN NEW;
  END IF;
  IF jsonb_typeof(action->'expires_at') IS DISTINCT FROM 'number'
     OR (action->>'expires_at')::numeric <= extract(epoch FROM clock_timestamp()) THEN
    RAISE EXCEPTION 'delegated authority is expired or missing';
  END IF;
  dependencies := action->'dependency_digests';
  IF jsonb_typeof(dependencies) IS DISTINCT FROM 'array' OR dependencies='[]'::jsonb THEN
    RAISE EXCEPTION 'authority dependencies required';
  END IF;
  IF TG_TABLE_NAME='ada_action_execution_events' THEN
    dependencies := dependencies || coalesce(NEW.event_json->'peer_dependencies','[]'::jsonb);
  END IF;
  IF EXISTS (
    SELECT FROM jsonb_array_elements_text(dependencies || ancestors) AS d(value)
    WHERE d.value IS NULL OR d.value !~ '^[0-9a-f]{64}$'
      OR EXISTS (SELECT FROM public.ada_revocation_events e WHERE e.tenant_id=NEW.tenant_id
          AND e.revoked_digest=d.value AND e.effective_at<=clock_timestamp())
      OR EXISTS (SELECT FROM public.ada_revocations r WHERE r.tenant_id=NEW.tenant_id
          AND r.subject_digest IN (d.value,'sha256:'||d.value) AND r.effective_at<=clock_timestamp())
  ) THEN RAISE EXCEPTION 'authority dependency is invalid or revoked'; END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER ada_guard_authorization BEFORE INSERT ON public.ada_action_receipt_context
FOR EACH ROW EXECUTE FUNCTION public.ada_guard_receipt_authority_v1();
CREATE TRIGGER ada_guard_execution BEFORE INSERT ON public.ada_action_execution_events
FOR EACH ROW WHEN (NEW.event_type='claimed') EXECUTE FUNCTION public.ada_guard_receipt_authority_v1();
CREATE OR REPLACE FUNCTION public.ada_lock_legacy_revocation_v1()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || ':ada-revocation-epoch',0));
  RETURN NEW;
END $$;
CREATE TRIGGER ada_lock_legacy_revocation BEFORE INSERT ON public.ada_revocations
FOR EACH ROW EXECUTE FUNCTION public.ada_lock_legacy_revocation_v1();
COMMIT;
