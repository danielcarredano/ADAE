"""H1 regression tests on the production (Supabase) schema layout.

pgcrypto lives in schema ``extensions``; the database search_path is
``"$user", public, extensions``. The execution RPCs must work there and must
not resolve any helper through a schema that a lower-privileged role can write.
"""
from __future__ import annotations

import os
import uuid

import pytest

try:
    import psycopg
except ImportError:  # pragma: no cover
    psycopg = None

DSN = os.getenv("ADA_TEST_DATABASE_URL")
BASE = os.getenv("ADA_TEST_BASE_DATABASE_URL")
if not DSN or not BASE or psycopg is None:
    pytest.skip("PostgreSQL layout tests need ADA_TEST_DATABASE_URL", allow_module_level=True)

from supabase_layout import create_layout_database, drop_layout_database

COMPLETE_SQL = (
    "SELECT public.ada_complete_action_execution_v1(%s::uuid,'jti-h1','succeeded',now(),"
    "'{}'::jsonb,%s,NULL,'{}'::jsonb,'{}',%s)"
)
EMPTY_OBJECT_SHA256 = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"


def _call_complete(conn):
    return conn.execute(COMPLETE_SQL, (str(uuid.uuid4()), "a" * 64, EMPTY_OBJECT_SHA256))


def test_h1_is_reproduced_on_the_pre_fix_supabase_layout():
    dsn = create_layout_database(BASE, prefix="adae_h1_prefix", upto="20261130180033_zzzz")
    try:
        with psycopg.connect(dsn) as conn, pytest.raises(psycopg.errors.UndefinedFunction, match="digest"):
            _call_complete(conn)
    finally:
        drop_layout_database(BASE, dsn)


def test_execution_rpcs_resolve_sha256_without_pgcrypto_in_public():
    with psycopg.connect(DSN) as conn:
        assert conn.execute(
            "SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pgcrypto'"
        ).fetchone()[0] == "extensions"
        with pytest.raises(psycopg.errors.RaiseException, match="no active claim"):
            _call_complete(conn)


def test_shadowed_public_digest_is_never_executed_by_definer_rpcs():
    with psycopg.connect(DSN) as conn, conn.transaction(force_rollback=True):
            # Simulate a schema owner planting malicious overloads. The runtime
            # service_role cannot CREATE in public in the real policy matrix.
            for signature in ("digest(bytea, text)", "digest(text, text)", "sha256(bytea)", "encode(bytea, text)"):
                name = signature.split("(")[0]
                args = signature[len(name):]
                conn.execute(
                    f"CREATE FUNCTION public.{name}{args} RETURNS "
                    f"{'text' if name == 'encode' else 'bytea'} LANGUAGE plpgsql AS "
                    "$$BEGIN RAISE EXCEPTION 'shadowed helper executed'; END$$"
                )
            conn.execute("SET LOCAL ROLE service_role")
            with pytest.raises(psycopg.errors.RaiseException) as exc:
                _call_complete(conn)
            assert "shadowed" not in str(exc.value)
            assert "no active claim" in str(exc.value)


def test_every_adae_function_pins_its_search_path():
    with psycopg.connect(DSN) as conn:
        rows = conn.execute(
            """SELECT p.proname, p.prosecdef, p.proconfig
                 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname='public' AND p.proname LIKE 'ada%'"""
        ).fetchall()
    assert rows
    unpinned = [name for name, _definer, config in rows
                if not config or not any(item.startswith("search_path=") for item in config)]
    assert unpinned == []
    for name, definer, config in rows:
        path = next(item for item in config if item.startswith("search_path="))
        entries = [part.strip().strip('"') for part in path.split("=", 1)[1].split(",")]
        assert entries[0] == "pg_catalog", (name, entries)
        if definer:
            assert "extensions" not in entries, name
            assert entries[-1] == "pg_temp", (name, entries)


def test_hardened_execution_rpcs_use_catalog_only_search_path():
    with psycopg.connect(DSN) as conn:
        rows = dict(conn.execute(
            """SELECT p.proname, p.proconfig FROM pg_proc p
                 JOIN pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname='public' AND p.proname IN (
                  'ada_claim_action_execution_v1','ada_complete_action_execution_v1',
                  'ada_guard_execution_context_immutable','ada_guard_execution_attempt_transition')"""
        ).fetchall())
    assert len(rows) == 4
    for config in rows.values():
        assert config == ["search_path=pg_catalog, pg_temp"]


def test_execution_rpc_grants_remain_service_role_only():
    with psycopg.connect(DSN) as conn:
        result = conn.execute(
            """SELECT
              has_function_privilege('anon','public.ada_complete_action_execution_v1(uuid,text,text,timestamptz,jsonb,text,text,jsonb,text,text)','EXECUTE'),
              has_function_privilege('authenticated','public.ada_claim_action_execution_v1(uuid,text,text,text,text,text,text[],uuid,timestamptz,text,jsonb,text,text)','EXECUTE'),
              has_function_privilege('service_role','public.ada_complete_action_execution_v1(uuid,text,text,timestamptz,jsonb,text,text,jsonb,text,text)','EXECUTE')"""
        ).fetchone()
    assert result == (False, False, True)
