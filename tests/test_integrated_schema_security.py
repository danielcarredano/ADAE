"""Catalog-level security regression checks for the ADAE 0.21 Supabase schema.

Run with ADA_TEST_SCHEMA_DSN pointing to a fresh disposable database after all
source migrations have been applied. This is separate from the 0.20 module-local
PostgreSQL fixtures, which intentionally build their own schema.
"""
from __future__ import annotations

import os

import pytest

try:
    import psycopg
except ImportError:  # pragma: no cover
    psycopg = None

DSN = os.getenv("ADA_TEST_SCHEMA_DSN")
pytestmark = pytest.mark.skipif(not DSN or psycopg is None, reason="needs fully migrated ADAE 0.21 schema")

NEW_TABLES = {
    "ada_action_receipt_bindings",
    "ada_liability_statements",
    "ada_liability_terms",
    "ada_log_checkpoints",
    "ada_merkle_leaf_texts",
    "ada_principal_workload_bindings",
    "ada_revocation_authorizations",
    "ada_signed_receipts",
    "ada_tenant_trust_domains",
}


def test_new_021_tables_are_postgres_owned_rls_enabled_and_tenant_scoped():
    with psycopg.connect(DSN) as conn:
        rows = conn.execute(
            """SELECT c.relname, c.relrowsecurity, pg_get_userbyid(c.relowner)
                 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='public' AND c.relkind='r' AND c.relname = ANY(%s)
                ORDER BY c.relname""",
            (sorted(NEW_TABLES),),
        ).fetchall()
        assert {name for name, _rls, _owner in rows} == NEW_TABLES
        assert all(rls is True and owner == "postgres" for _name, rls, owner in rows)

        policies = conn.execute(
            """SELECT tablename, roles, cmd, qual
                 FROM pg_policies
                WHERE schemaname='public' AND tablename = ANY(%s)""",
            (sorted(NEW_TABLES),),
        ).fetchall()

    by_table = {name: [] for name in NEW_TABLES}
    for name, roles, command, predicate in policies:
        by_table[name].append((roles, command, predicate or ""))
    for name, entries in by_table.items():
        tenant_read = [p for p in entries if "authenticated" in p[0] and p[1] == "SELECT"]
        assert len(tenant_read) == 1, f"{name} must have one authenticated SELECT policy"
        predicate = tenant_read[0][2]
        assert "ada_tenant_memberships" in predicate, name
        assert "auth.uid()" in predicate, name
        assert all(p[1] == "SELECT" for p in entries), f"unexpected write policy on {name}"


def test_new_021_tables_have_no_direct_write_privileges_for_api_or_runtime_roles():
    with psycopg.connect(DSN) as conn:
        for table in sorted(NEW_TABLES):
            qualified = f"public.{table}"
            for role in ("anon", "authenticated", "service_role"):
                has_write = conn.execute(
                    "SELECT has_table_privilege(%s,%s,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')",
                    (role, qualified),
                ).fetchone()[0]
                assert not has_write, f"{role} can mutate {qualified} directly"
            assert conn.execute("SELECT has_table_privilege('authenticated',%s,'SELECT')", (qualified,)).fetchone()[0]
            assert conn.execute("SELECT has_table_privilege('service_role',%s,'SELECT')", (qualified,)).fetchone()[0]
            assert not conn.execute("SELECT has_table_privilege('anon',%s,'SELECT')", (qualified,)).fetchone()[0]


def test_v4_is_the_only_service_role_action_acceptance_rpc():
    signatures = {
        "v4": "public.ada_accept_action_v4(jsonb)",
        "v3": "public.ada_consume_action_bundle_v3(uuid,text,timestamptz,jsonb,jsonb,text,jsonb,jsonb)",
    }
    with psycopg.connect(DSN) as conn:
        assert conn.execute("SELECT to_regprocedure(%s) IS NOT NULL", (signatures["v4"],)).fetchone()[0]
        assert conn.execute("SELECT to_regprocedure(%s) IS NOT NULL", (signatures["v3"],)).fetchone()[0]
        for role in ("anon", "authenticated"):
            assert not conn.execute("SELECT has_function_privilege(%s,%s,'EXECUTE')", (role, signatures["v4"])).fetchone()[0]
            assert not conn.execute("SELECT has_function_privilege(%s,%s,'EXECUTE')", (role, signatures["v3"])).fetchone()[0]
        assert conn.execute("SELECT has_function_privilege('service_role',%s,'EXECUTE')", (signatures["v4"],)).fetchone()[0]
        assert not conn.execute("SELECT has_function_privilege('service_role',%s,'EXECUTE')", (signatures["v3"],)).fetchone()[0]


def test_new_definer_rpcs_pin_catalog_only_search_path():
    functions = (
        "ada_accept_action_v4",
        "ada_append_authorized_revocation_v1",
        "ada_claim_action_execution_v1",
        "ada_store_log_checkpoint_v1",
    )
    with psycopg.connect(DSN) as conn:
        rows = conn.execute(
            """SELECT p.proname, p.prosecdef, p.proconfig
                 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname='public' AND p.proname = ANY(%s)""",
            (list(functions),),
        ).fetchall()
    assert {name for name, _definer, _config in rows} == set(functions)
    for name, definer, config in rows:
        assert definer is True, name
        assert config == ["search_path=pg_catalog, pg_temp"], (name, config)
