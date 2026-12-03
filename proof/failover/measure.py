"""Driven by run.sh on a disposable physically replicated pair."""

import asyncio
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import psycopg
from adae_testkit import (
    RECEIPT_SIGNER,
    KeySigner,
    add_trust_anchor,
    new_tenant,
    register_consumer,
)
from supabase_layout import create_layout_database

from ada_ledger.postgres import PostgresLedger, ReplayDetected
from ada_ledger.receipts import verify_receipt


def runtime(dsn):
    restricted = psycopg.conninfo.make_conninfo(dsn, options="-c role=service_role")
    return PostgresLedger(restricted, receipt_signer=RECEIPT_SIGNER)


async def run(primary, standby_socket):
    base = os.environ["ADA_TEST_BASE_DATABASE_URL"]
    dsn = create_layout_database(base, prefix="adae_lost_reply")
    os.environ["ADA_TEST_DATABASE_URL"] = dsn
    from test_request_path_postgres import CONSUMER, Env

    with psycopg.connect(dsn) as db:
        dbname = db.info.dbname
        version = db.execute("SHOW server_version").fetchone()[0]
        assert db.execute("SHOW synchronous_commit").fetchone() == ("remote_apply",)
    standby = psycopg.conninfo.make_conninfo(
        host=standby_socket, dbname=dbname, user="postgres"
    )
    tenant = new_tenant(dsn)
    root = KeySigner("root-key")
    add_trust_anchor(
        dsn,
        tenant,
        key_type="root_authority",
        subject="org:acme",
        jwk=root.public_jwk(),
    )
    admin = PostgresLedger(dsn, receipt_signer=RECEIPT_SIGNER)
    await admin.open()
    try:
        ack = await register_consumer(admin, tenant, CONSUMER)
    finally:
        await admin.close()
    ledger = runtime(dsn)
    await ledger.open()
    env = Env(ledger, tenant, root, ack)
    chain, _ = env.chain()
    nonce, jti = uuid.uuid4().hex, uuid.uuid4().hex
    observed = asyncio.get_running_loop().create_future()

    async def endpoint(reader, writer):
        try:
            request = json.loads(await reader.readline())
            receipt = await env.accept(chain, amount=7, currency="USD", **request)
            # accept_request has left its transaction. With remote_apply the standby
            # already replayed the commit. Kill the sole writer before writing any reply.
            await asyncio.to_thread(
                subprocess.run,
                ["docker", "kill", primary],
                check=True,
                stdout=subprocess.DEVNULL,
                timeout=15,
            )
            observed.set_result(receipt["receipt_jws"])  # test oracle only
        except Exception as exc:  # noqa: BLE001 - surface any server error to the test client
            observed.set_exception(exc)
        finally:
            writer.close()
            await writer.wait_closed()

    try:
        async with await asyncio.start_server(endpoint, "127.0.0.1", 0) as server:
            reader, writer = await asyncio.open_connection(
                *server.sockets[0].getsockname()
            )
            writer.write(json.dumps({"nonce": nonce, "jti": jti}).encode() + b"\n")
            await writer.drain()
            received = await reader.read()
            writer.close()
            await writer.wait_closed()
            original_signature = await observed
            assert received == b""
    finally:
        await ledger.close()

    with psycopg.connect(standby, autocommit=True) as db:
        assert db.execute("SELECT pg_is_in_recovery()").fetchone() == (True,)
        assert db.execute("SELECT pg_promote(true, 30)").fetchone() == (True,)
        assert db.execute("SELECT pg_is_in_recovery()").fetchone() == (False,)
    # Reconcile via the caller's original identifiers on a new connection, without
    # supplying a server-returned digest or an in-memory receipt.
    restricted = psycopg.conninfo.make_conninfo(standby, options="-c role=service_role")
    with psycopg.connect(restricted) as db:
        [(signature, digest)] = db.execute(
            "SELECT r.receipt_jws,a.action_digest FROM public.ada_signed_receipts r "
            "JOIN public.ada_accepted_actions a USING (tenant_id, action_jti) "
            "WHERE r.tenant_id=%s AND r.action_jti=%s",
            (tenant, jti),
        ).fetchall()
    recovered = verify_receipt(signature, RECEIPT_SIGNER.public_jwk())
    assert signature == original_signature and recovered["action_digest"] == digest
    assert recovered["tenant_id"] == tenant and recovered["action_jti"] == jti
    ledger = runtime(standby)
    await ledger.open()
    try:
        env = Env(ledger, tenant, root, ack)
        try:
            await env.accept(chain, nonce=nonce, jti=jti, amount=7, currency="USD")
        except ReplayDetected:
            pass
        else:
            raise AssertionError("accepted the charge twice")

        calls = []

        async def execute():
            try:
                claim = await env.claim(recovered, chain[-1]["payload"]["delegatee"])
            except ReplayDetected:
                return "replay"
            assert claim["status"] == "claimed"
            calls.append(jti)  # simulated downstream effect, only after a durable claim
            await ledger.complete_action_execution(
                tenant_id=tenant, action_jti=jti, status="succeeded", result={"paid": 7}
            )
            return "succeeded"

        outcomes = sorted(await asyncio.gather(execute(), execute()))
        assert outcomes == ["replay", "succeeded"] and calls == [jti]
    finally:
        await ledger.close()
    with psycopg.connect(standby) as db:
        for table in (
            "ada_request_nonces",
            "ada_accepted_actions",
            "ada_signed_receipts",
            "ada_action_execution_attempts",
        ):
            assert db.execute(
                f"SELECT count(*) FROM public.{table} WHERE tenant_id=%s", (tenant,)
            ).fetchone() == (1,)
        usage = db.execute(
            "SELECT calls,spend_minor FROM public.ada_delegation_usage WHERE tenant_id=%s",
            (tenant,),
        ).fetchall()
        assert usage == [(1, 7)] * len(chain)
        assert db.execute(
            "SELECT status FROM public.ada_action_execution_attempts WHERE tenant_id=%s",
            (tenant,),
        ).fetchone() == ("succeeded",)
    return {
        "postgres": version,
        "commit_mode": "remote_apply",
        "primary_stop": "SIGKILL",
        "client_response_bytes": len(received),
        "original_signed_receipt_recovered": True,
        "accepted_actions": 1,
        "accept_retry": "replay",
        "calls_per_hop": 1,
        "spend_per_hop": 7,
        "chain_depth": len(chain),
        "execution_claims": outcomes,
        "simulated_adapter_calls": len(calls),
    }


if __name__ == "__main__":
    if not __debug__ or not Path(sys.argv[2]).is_dir():
        raise SystemExit("run via proof/failover/run.sh with assertions enabled")
    print(json.dumps(asyncio.run(run(*sys.argv[1:])), indent=2))
