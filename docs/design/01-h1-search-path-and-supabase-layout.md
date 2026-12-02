# H1 — schema-qualified hashing and pinned `search_path`

Status: implemented in `migrations/20261202000100_h1_qualify_digest_pin_search_paths.sql` (0.18.0).

## Problem

`ada_claim_action_execution_v1` and `ada_complete_action_execution_v1` (migration
`202611300006`) are `SECURITY DEFINER` and were pinned to
`search_path=pg_catalog,public`, but called an unqualified `digest()`.

* On the Supabase layout pgcrypto is installed in schema `extensions`, so both
  RPCs failed with `function digest(bytea, unknown) does not exist`. Execution
  enforcement was unusable in production.
* If any role that can reach the RPC can `CREATE` in `public` (Supabase grants
  this to API roles on many projects), it could plant `public.digest(bytea,text)`
  and have it executed with the migration owner's privileges.
* CI never saw it because `tests/postgres_fixture.sql` installed pgcrypto into
  `public`.

## Fix

* Both RPCs are replaced (same signatures and grants) with
  `SET search_path = pg_catalog, pg_temp`, `pg_catalog.sha256()` (built in since
  PostgreSQL 11; no extension dependency) and fully qualified object references.
* Trigger functions without a pinned path (`ada_guard_execution_*`) and the
  baseline guards pinned to `pg_catalog, public` are re-pinned to
  `pg_catalog, pg_temp`. `ALTER FUNCTION … SET` is idempotent, so the migration
  is safe on the live project, which already applied an equivalent
  `adae_pin_execution_trigger_search_paths`.
* Every new hardened function added in 0.18.0 uses `pg_catalog, pg_temp` and
  qualifies `public.*` objects.

## Test harness change (catches this class of bug)

`tests/conftest.py` now creates a fresh database per session using the
production layout (`tests/supabase_layout.py`):

1. platform stub (`anon`/`authenticated`/`service_role`, `auth.users`,
   `auth.uid()`, schema `extensions`, `CREATE` on `public` for `service_role`);
2. database `search_path = "$user", public, extensions`;
3. the exported baseline snapshot (installs pgcrypto **in `extensions`**);
4. every file in `migrations/` in lexical order.

The old `tests/postgres_fixture.sql` (pgcrypto in `public`, looser CHECKs) is
removed. Running on the real layout immediately surfaced a second production
defect: the live `ada_verification_results` CHECKs require `sha256:<hex>` digests
while the enterprise path wrote bare hex, so every enterprise authorization would
have failed on the live schema. The ledger now normalizes those two columns.

`tests/test_h1_supabase_layout.py`:

* reproduces H1 on a database built only up to the pre-fix migrations;
* proves both RPCs work with pgcrypto only in `extensions`;
* plants `public.digest`, `public.sha256` and `public.encode` as
  `service_role` and proves the definer RPCs never execute them;
* asserts every `public.ada*` function pins `search_path` starting with
  `pg_catalog`, and every `SECURITY DEFINER` one ends with `pg_temp` and never
  includes `extensions`;
* asserts grants remain `service_role`-only.
