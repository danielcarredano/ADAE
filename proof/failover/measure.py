"""Driven by run.sh on a disposable physically replicated pair."""

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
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


async def kill_primary(primary):
    await asyncio.to_thread(
        subprocess.run,
        ["docker", "kill", primary],
        check=True,
        stdout=subprocess.DEVNULL,
        timeout=15,
    )


async def interrupt_commit(primary, dsn, standby, env, chain, nonce, jti):
    epoch = await env.epoch()
    with (
        psycopg.connect(dsn, autocommit=True) as observer,
        psycopg.connect(standby, autocommit=True) as replica,
    ):
        replica.execute("SELECT pg_wal_replay_pause()")
        try:
            task = asyncio.create_task(
                env.accept(
                    chain, amount=7, currency="USD", nonce=nonce, jti=jti, epoch=epoch
                )
            )
            try:
                async with asyncio.timeout(10):
                    while True:
                        # COMMIT is waiting for remote application, but its WAL must
                        # already have reached durable storage on the standby.
                        commit_wait, flushed = observer.execute(
                            """SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                               WHERE datname=current_database()
                                 AND wait_event='SyncRep' AND query='COMMIT'),
                               pg_current_wal_flush_lsn()::text"""
                        ).fetchone()
                        paused, received = replica.execute(
                            "SELECT pg_get_wal_replay_pause_state()='paused', "
                            "pg_last_wal_receive_lsn() >= %s::pg_lsn",
                            (flushed,),
                        ).fetchone()
                        if commit_wait and paused and received:
                            break
                        assert not task.done(), "acceptance returned before the fault"
                        await asyncio.sleep(0.02)
                await kill_primary(primary)
                try:
                    await asyncio.wait_for(task, 10)
                except psycopg.OperationalError as exc:
                    return type(exc).__name__
                raise AssertionError("interrupted COMMIT returned a receipt")
            finally:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
        finally:
            replica.execute("SELECT pg_wal_replay_resume()")


def submit_payment(path, key):
    # Separate durable provider fixture: the effect is this committed unique row.
    with sqlite3.connect(path) as provider:
        provider.execute(
            "CREATE TABLE IF NOT EXISTS payment (payment_id TEXT NOT NULL, "
            "idempotency_key TEXT PRIMARY KEY, amount INTEGER NOT NULL)"
        )
        provider.execute(
            "INSERT INTO payment VALUES (?, ?, 7) ON CONFLICT DO NOTHING",
            (uuid.uuid4().hex, key),
        )
        return provider.execute(
            "SELECT payment_id, amount FROM payment WHERE idempotency_key=?", (key,)
        ).fetchone()


async def crashed_executor(dsn, receipt, principal, path):
    ledger = runtime(dsn)
    await ledger.open()
    from test_request_path_postgres import CONSUMER

    claim = await ledger.claim_action_execution(
        tenant_id=receipt["tenant_id"],
        action_jti=receipt["action_jti"],
        action_digest=receipt["action_digest"],
        principal_subject=principal,
        oauth_client_id="agent-client",
        executor_id=CONSUMER,
        allowed_audiences=["payments-api"],
    )
    assert claim["status"] == "claimed"
    submit_payment(path, claim["idempotency_key"])
    os._exit(73)  # committed payment, no completion or graceful process exit


async def fence_and_reseed(primary, original, survivor, standby_socket):
    # No application clients are routed to either side during the divergence.
    # Local commit applies only to a private diagnostic row on the abandoned node.
    with (
        psycopg.connect(original, autocommit=True) as old,
        psycopg.connect(survivor) as chosen,
    ):
        assert old.execute("SELECT pg_is_in_recovery()").fetchone() == (False,)
        assert chosen.execute("SELECT pg_is_in_recovery()").fetchone() == (False,)
        old.execute("SET synchronous_commit=local")
        old.execute("INSERT INTO lab_timeline VALUES ('old')")
        chosen.execute("INSERT INTO lab_timeline VALUES ('survivor')")
        assert old.execute("TABLE lab_timeline").fetchall() == [("old",)]
        assert chosen.execute("TABLE lab_timeline").fetchall() == [("survivor",)]
    await kill_primary(primary)
    # Recreate the former writer with empty storage, from a new physical base backup.
    await asyncio.to_thread(
        subprocess.run,
        [
            "bash",
            str(Path(__file__).with_name("rejoin.sh")),
            primary,
            standby_socket,
        ],
        check=True,
        timeout=30,
    )
    replica = psycopg.conninfo.make_conninfo(
        survivor, host=str(Path(standby_socket).with_name("rejoined"))
    )
    async with asyncio.timeout(25):
        while True:
            try:
                with psycopg.connect(replica, connect_timeout=1) as db:
                    assert db.execute("SELECT pg_is_in_recovery()").fetchone() == (
                        True,
                    )
                    assert db.execute("TABLE lab_timeline").fetchall() == [
                        ("survivor",)
                    ]
                break
            except psycopg.OperationalError:
                await asyncio.sleep(0.2)
    return replica


async def run(primary, standby_socket, mode):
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
            await kill_primary(primary)
            observed.set_result(receipt["receipt_jws"])  # test oracle only
        except Exception as exc:  # noqa: BLE001 - surface any server error to the test client
            observed.set_exception(exc)
        finally:
            writer.close()
            await writer.wait_closed()

    try:
        original_signature = None
        received = b""
        commit_error = None
        if mode == "split-brain":
            with psycopg.connect(dsn) as db:
                db.execute("CREATE TABLE lab_timeline (branch text PRIMARY KEY)")
            receipt = await env.accept(
                chain, amount=7, currency="USD", nonce=nonce, jti=jti
            )
            original_signature = receipt["receipt_jws"]
        elif mode == "during-commit":
            commit_error = await interrupt_commit(
                primary, dsn, standby, env, chain, nonce, jti
            )
        else:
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
    replica = None
    if mode == "split-brain":
        replica = await fence_and_reseed(primary, dsn, standby, standby_socket)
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
    if original_signature is not None:
        assert signature == original_signature
    assert recovered["action_digest"] == digest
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

        principal = chain[-1]["payload"]["delegatee"]
        with tempfile.TemporaryDirectory() as scratch:
            path = str(Path(scratch) / "provider.sqlite")
            child = await asyncio.to_thread(
                subprocess.run,
                [
                    sys.executable,
                    __file__,
                    "--executor",
                    standby,
                    json.dumps(recovered),
                    principal,
                    path,
                ],
                timeout=20,
            )
            assert child.returncode == 73
            with psycopg.connect(restricted) as db:
                key, status = db.execute(
                    "SELECT idempotency_key,status FROM public.ada_action_execution_attempts "
                    "WHERE tenant_id=%s AND action_jti=%s",
                    (tenant, jti),
                ).fetchone()
                assert status == "claimed"
            try:
                await env.claim(recovered, principal)
            except ReplayDetected:
                pass
            else:
                raise AssertionError("executor restart obtained another claim")

            with sqlite3.connect(path) as provider:
                payment = provider.execute(
                    "SELECT payment_id, amount FROM payment WHERE idempotency_key=?",
                    (key,),
                ).fetchone()
                assert payment is not None and payment[1] == 7
                # Verify the recovered key, not a newly minted request ID, deduplicates
                # a manual retry at a provider that honors idempotency.
                assert submit_payment(path, key) == payment
                assert provider.execute("SELECT count(*) FROM payment").fetchone() == (
                    1,
                )
            await ledger.complete_action_execution(
                tenant_id=tenant,
                action_jti=jti,
                status="succeeded",
                result={"payment_id": payment[0], "paid": payment[1]},
            )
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
    if replica:
        # Observe replay of the post-recovery execution, not just the base backup.
        async with asyncio.timeout(10):
            while True:
                with psycopg.connect(replica) as db:
                    row = db.execute(
                        "SELECT r.receipt_jws,e.status FROM public.ada_signed_receipts r "
                        "JOIN public.ada_action_execution_attempts e USING (tenant_id,action_jti) "
                        "WHERE r.tenant_id=%s AND r.action_jti=%s",
                        (tenant, jti),
                    ).fetchall()
                if row == [(signature, "succeeded")]:
                    break
                await asyncio.sleep(0.1)
    return {
        "mode": mode,
        "database_commit_error": commit_error,
        "postgres": version,
        "commit_mode": "remote_apply",
        "primary_stop": "SIGKILL",
        "client_response_bytes": None if replica else len(received),
        "divergent_writers_fenced_and_rejoined": bool(replica),
        "original_signed_receipt_recovered": True,
        "accepted_actions": 1,
        "accept_retry": "replay",
        "calls_per_hop": 1,
        "spend_per_hop": 7,
        "chain_depth": len(chain),
        "executor_exit_after_effect": 73,
        "execution_retry": "replay",
        "reconciled_status": "succeeded",
        "provider_retry_matched_original_payment": True,
        "simulated_payments": 1,
    }


if __name__ == "__main__":
    if sys.argv[1] == "--executor":
        _, dsn, receipt, principal, path = sys.argv[1:]
        asyncio.run(crashed_executor(dsn, json.loads(receipt), principal, path))
        raise SystemExit("executor did not simulate a crash")
    if not __debug__ or not Path(sys.argv[2]).is_dir():
        raise SystemExit("run via proof/failover/run.sh with assertions enabled")
    print(json.dumps(asyncio.run(run(*sys.argv[1:])), indent=2))
