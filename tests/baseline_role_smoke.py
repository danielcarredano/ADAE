"""CI smoke for the Supabase baseline. Requires a new, empty, disposable database."""

import asyncio
from pathlib import Path

import psycopg
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb
from test_postgres_concurrency import (
    DSN,
    exercise_execution_role,
    new_consumer_jwk,
    new_tenant,
)

from ada_ledger.canonical_json import sha256_json
from ada_ledger.postgres import LedgerRejected, PostgresLedger


def seed_legacy_receipt(tenant):
    """Represent an outstanding 0.17 receipt with a budget reservation."""
    delegation = "d" * 64
    action = {
        "jti": "legacy-receipt",
        "agent_id": "agent:legacy",
        "principal_subject": "agent:legacy",
        "oauth_client_id": "legacy-client",
        "audience": "adae://legacy",
        "delegation_digest": delegation,
        "parameters": {},
        "parameters_digest": sha256_json({}),
    }
    digest = sha256_json(action)
    action["action_digest"] = digest
    verification = {"result_json": {}, "result_digest": sha256_json({})}
    with psycopg.connect(DSN) as db:
        db.execute(
            """INSERT INTO public.ada_accepted_actions
                   (tenant_id,action_jti,action_digest,agent_id,delegation_digest)
                   VALUES (%s,%s,%s,%s,%s)""",
            (tenant, action["jti"], digest, action["agent_id"], delegation),
        )
        db.execute(
            """INSERT INTO public.ada_delegation_usage
                   (tenant_id,delegation_digest,calls,spend_minor,currency,max_calls,max_spend_minor)
                   VALUES (%s,%s,1,125,'USD',5,1000)""",
            (tenant, delegation),
        )
        db.execute(
            """INSERT INTO public.ada_action_receipt_context
                   (tenant_id,action_jti,action_digest,action_record_json,parameters_json,parameters_digest,
                   delegation_digests,verification_json,verification_digest,evidence_digest)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (
                tenant,
                action["jti"],
                digest,
                Jsonb(action),
                Jsonb({}),
                action["parameters_digest"],
                Jsonb([delegation]),
                Jsonb(verification),
                sha256_json(verification),
                verification["result_digest"],
            ),
        )
    return action


async def verify_legacy_receipt(runtime_dsn, tenant, action):
    executor = "spiffe://example.org/legacy-executor"
    _, key = new_consumer_jwk("legacy-consumer")
    ledger = PostgresLedger(runtime_dsn)
    try:
        await ledger.open()
        await ledger.assert_runtime_schema_ready(require_tls=False)
        await ledger.register_revocation_consumer(
            tenant_id=tenant,
            consumer_id=executor,
            display_name="Upgrade smoke",
            key_id="legacy-consumer",
            public_jwk=key,
        )
        try:
            await ledger.claim_action_execution(
                tenant_id=tenant,
                action_jti=action["jti"],
                action_digest=action["action_digest"],
                principal_subject=action["principal_subject"],
                oauth_client_id=action["oauth_client_id"],
                executor_id=executor,
                allowed_audiences=[action["audience"]],
            )
        except LedgerRejected as exc:
            assert "delegated authority is expired or missing" in str(exc.__cause__)
        else:
            raise AssertionError(
                "legacy receipt unexpectedly reached an execution claim"
            )
        bundle = await ledger.get_execution_evidence_bundle(
            tenant_id=tenant, action_jti=action["jti"]
        )
        assert bundle["receipt_context"]["action_record_json"] == action
        assert bundle["attempt"] is None and not bundle["events"]
    finally:
        await ledger.close()
    with psycopg.connect(runtime_dsn) as db:
        assert db.execute(
            "SELECT calls,spend_minor FROM public.ada_delegation_usage WHERE tenant_id=%s",
            (tenant,),
        ).fetchone() == (1, 125)


def main():
    root = Path(__file__).resolve().parents[1]
    with psycopg.connect(DSN) as db:
        if (
            db.execute("SELECT current_database()").fetchone()[0]
            != "adae_baseline_test"
        ):
            raise ValueError("use a fresh disposable adae_baseline_test database")
        if db.execute(
            "SELECT to_regnamespace('auth'),to_regclass('public.ada_tenants')"
        ).fetchone() != (None, None):
            raise ValueError("database is not empty")
        fixture = (root / "tests/postgres_fixture.sql").read_text()
        db.execute(
            fixture[
                fixture.index("DO $$") : fixture.index(
                    "CREATE TABLE IF NOT EXISTS public.ada_tenants"
                )
            ]
        )
        db.execute(
            (root / "database/baselines/adae_public_schema_snapshot.sql").read_text()
        )
    with psycopg.connect(DSN, autocommit=True) as db:
        for path in sorted((root / "migrations").glob("*.sql")):
            if path.name.startswith("20261130") and not path.name.startswith(
                "202611300001_"
            ):
                db.execute(path.read_text())
        db.execute("GRANT USAGE ON SCHEMA extensions,auth TO service_role")
    tenant = new_tenant()
    legacy = seed_legacy_receipt(tenant)
    with psycopg.connect(DSN, autocommit=True) as db:
        db.execute((root / "database/legacy/0.18/202612030001_receipt_authority.sql").read_text())
    runtime_dsn = make_conninfo(DSN, options="-c role=service_role")
    asyncio.run(verify_legacy_receipt(runtime_dsn, tenant, legacy))
    exercise_execution_role(runtime_dsn)


if __name__ == "__main__":
    main()
