-- These legacy serial/identity sequences have no client-side use.
-- Runtime writes go through the backend service_role only.
REVOKE ALL ON SEQUENCE
  public.ada_accepted_actions_sequence_id_seq,
  public.ada_audit_events_id_seq,
  public.ada_trust_anchor_events_id_seq
FROM PUBLIC, anon, authenticated, service_role;

GRANT USAGE, SELECT ON SEQUENCE
  public.ada_accepted_actions_sequence_id_seq,
  public.ada_audit_events_id_seq,
  public.ada_trust_anchor_events_id_seq
TO service_role;

COMMENT ON SEQUENCE public.ada_accepted_actions_sequence_id_seq IS
  'Backend-only sequence for accepted ADAE action receipts.';
COMMENT ON SEQUENCE public.ada_audit_events_id_seq IS
  'Backend-only sequence for append-only ADAE audit evidence.';
COMMENT ON SEQUENCE public.ada_trust_anchor_events_id_seq IS
  'Backend-only sequence for append-only ADAE trust-anchor events.';

-- Future public objects must be opt-in for every API/runtime role.
-- New migrations must issue explicit, narrow GRANT statements as needed.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON TABLES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM PUBLIC, anon, authenticated, service_role;
-- Function EXECUTE is globally granted to PUBLIC by PostgreSQL by default;
-- schema-local revokes cannot cancel a global default, so revoke it globally.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;
