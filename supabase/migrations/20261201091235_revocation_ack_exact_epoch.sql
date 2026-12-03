-- ADAE revocation delivery v1: every acknowledgement covers exactly one event epoch.
-- The consumer must acknowledge epochs in order. A later epoch on an earlier
-- event row is not accepted as a shortcut around an unacknowledged event.
CREATE OR REPLACE FUNCTION public.ada_guard_revocation_delivery_ack()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE
  required_epoch bigint;
BEGIN
  SELECT epoch INTO required_epoch
  FROM public.ada_revocation_events
  WHERE tenant_id=NEW.tenant_id AND event_digest=NEW.event_digest;
  IF required_epoch IS NULL THEN
    RAISE EXCEPTION 'revocation event does not exist for tenant'
      USING ERRCODE='23503';
  END IF;
  IF NEW.consumer_epoch <> required_epoch THEN
    RAISE EXCEPTION 'consumer acknowledgement must bind the exact event epoch: expected %, received %',
      required_epoch, NEW.consumer_epoch
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END;
$function$;

REVOKE ALL ON FUNCTION public.ada_guard_revocation_delivery_ack()
  FROM PUBLIC, anon, authenticated;

COMMENT ON FUNCTION public.ada_guard_revocation_delivery_ack() IS
  'Requires each signed consumer acknowledgement to bind the exact revocation event epoch.';
