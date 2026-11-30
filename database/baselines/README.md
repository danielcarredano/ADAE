# ADAE database baseline snapshot

`adae_public_schema_snapshot.sql` is a point-in-time schema snapshot of the ADAE-owned `public.ada_*` objects exported from the connected Supabase project on 2026-11-30 (PostgreSQL 17.12.0.002).

It includes the 17 ADAE tables and their 147 columns, 104 constraints, 22 non-constraint indexes, 17 RLS policies, RLS enablement, 17 ADAE functions, 18 triggers, object comments, and the effective table/sequence/function ACLs for `anon`, `authenticated`, `service_role`, and `PUBLIC`.

## Scope and prerequisites

- This is a clean-install snapshot, **not an incremental migration**. It is intentionally outside `migrations/` so normal migration tooling will not apply it to the existing project and duplicate objects.
- It includes only `public.ada_*` objects. It deliberately excludes legacy `agent_*`, content-provenance, and other unrelated tables and objects.
- It expects a Supabase-managed platform project that already provides the `auth` schema, `auth.users`, `auth.uid()`, and the `anon`, `authenticated`, and `service_role` roles. The snapshot creates/uses the `extensions` schema and installs `pgcrypto` there.
- It contains no tenant records, user records, keys, credentials, or production data.
- It does not configure Supabase Auth JWT signing keys, API exposure settings, Storage buckets, or project-level settings.

## Verification performed

The snapshot was replayed into a fresh PostgreSQL 17 database with only the Supabase platform prerequisites stubbed locally. The replay completed, and object counts matched the source schema: 17 tables, 147 columns, 104 constraints, 22 non-constraint indexes, 17 policies, 17 RLS-enabled tables, 17 functions, and 18 triggers. The effective table privilege matrix for `anon`, `authenticated`, and `service_role` also matched the source fingerprint.

A rollback-only smoke test against the replayed schema verified atomic action acceptance, nonce replay rejection, and cumulative delegation budget counters.

For a new Supabase project, review this snapshot and its platform prerequisites before using it as the initial schema. Do not apply it to the existing project, and do not layer the historical incremental ADAE migrations on top of this current-state snapshot.
