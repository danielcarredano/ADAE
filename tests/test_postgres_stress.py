from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
import test_postgres_concurrency as postgres_tests

DSN = os.getenv("ADA_TEST_DATABASE_URL")
if not DSN or postgres_tests.psycopg is None:
    pytest.skip("set ADA_TEST_DATABASE_URL and install psycopg for PostgreSQL stress tests", allow_module_level=True)


@pytest.fixture(scope="module", autouse=True)
def ensure_stress_schema():
    """Reuse a suite-initialized schema, or bootstrap when this file runs alone."""
    with postgres_tests.psycopg.connect(DSN) as conn:
        initialized = conn.execute("SELECT to_regclass('public.ada_tenants')").fetchone()[0]
    if initialized is not None:
        yield
        return

    previous_dsn = postgres_tests.DSN
    postgres_tests.DSN = DSN
    fixture = postgres_tests.prepare_database.__wrapped__()
    try:
        next(fixture)
        yield
    finally:
        fixture.close()
        postgres_tests.DSN = previous_dsn


def test_16_way_concurrent_actions_cannot_exceed_one_shared_delegation_call():
    tenant_id = postgres_tests.new_tenant()
    worker_count = 16
    barrier = threading.Barrier(worker_count)

    def run(index: int):
        agent = f"chaos-agent-{index}"
        child = f"chaos-child-{index}"
        jti = f"chaos-jti-{index}"
        from hashlib import sha256

        digest = sha256(jti.encode("ascii")).hexdigest()
        path = [
            {"delegation_digest": "root-chaos-shared", "max_calls": 1},
            {"delegation_digest": child, "max_calls": 10},
        ]
        try:
            postgres_tests.call_bundle(
                tenant_id,
                f"chaos-nonce-{index}-0123456789abcdef",
                agent,
                child,
                jti,
                digest,
                path,
                barrier,
            )
            return "accepted"
        except postgres_tests.psycopg.Error as exc:
            return getattr(exc, "sqlstate", "unknown")

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        results = list(executor.map(run, range(worker_count)))

    assert results.count("accepted") == 1
    assert results.count("P0001") == worker_count - 1
    with postgres_tests.psycopg.connect(DSN) as conn:
        assert conn.execute(
            "SELECT calls FROM public.ada_delegation_usage "
            "WHERE tenant_id=%s AND delegation_digest='root-chaos-shared'",
            (tenant_id,),
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT count(*) FROM public.ada_accepted_actions WHERE tenant_id=%s",
            (tenant_id,),
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT count(*) FROM public.ada_request_nonces WHERE tenant_id=%s",
            (tenant_id,),
        ).fetchone()[0] == 1
