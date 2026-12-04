"""Depth, time, and state-transition experiments on a fresh disposable ledger."""

import asyncio
import base64
import hashlib
import json
import math
import os
import platform
import sqlite3
import subprocess
import tempfile
import time
import uuid
from datetime import UTC, datetime, timedelta
from functools import partial
from importlib.metadata import version
from pathlib import Path

import psycopg
from adae_testkit import (
    RECEIPT_SIGNER,
    KeySigner,
    ack_all,
    add_trust_anchor,
    new_tenant,
    register_consumer,
    revoke,
    verification_record,
)
from psycopg_pool import AsyncConnectionPool, PoolTimeout
from sqlite_trace import run_trace
from supabase_layout import create_layout_database, drop_layout_database

from ada_ledger.canonical_json import canonicalize_json
from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    verify_delegation_chain,
)
from ada_ledger.postgres import LedgerRejected, PostgresLedger, ReplayDetected
from ada_ledger.request_path import RequestDenied, RevocationEpochClaim


def percentile_ms(times):
    ordered = sorted(times)
    return {
        f"p{p}": round(ordered[math.ceil(len(times) * p / 100) - 1] / 1e6, 3)
        for p in (50, 95, 99)
    }


def counts(conn, tenant):
    tables = (
        "ada_accepted_actions",
        "ada_request_nonces",
        "ada_signed_receipts",
        "ada_action_receipt_bindings",
        "ada_merkle_leaf_texts",
    )
    return [
        conn.execute(
            f"SELECT count(*) FROM public.{table} WHERE tenant_id=%s", (tenant,)
        ).fetchone()[0]
        for table in tables
    ]


def usage(conn, tenant):
    return conn.execute(
        "SELECT calls,spend_minor FROM public.ada_delegation_usage WHERE tenant_id=%s",
        (tenant,),
    ).fetchall()


async def validity_boundaries(chain, params, go_input):
    start = max(e["payload"]["not_before"] for e in chain)
    end = min(e["payload"]["expires_at"] for e in chain)
    outcomes = {}
    for label, instant, expected in (
        ("before_start", start - 1, False),
        ("at_start", start, True),
        ("before_expiry", end - 1, True),
        ("at_expiry", end, False),
    ):
        try:
            ids = verify_delegation_chain(
                chain, **params, now=datetime.fromtimestamp(instant, UTC)
            )
        except DelegationChainError:
            ids = None
        result = await asyncio.to_thread(
            subprocess.run,
            [os.environ["ADAE_GO_VERIFY"]],
            input=json.dumps({**go_input, "now": instant}).encode(),
            capture_output=True,
            timeout=15,
        )
        go = json.loads(result.stdout)
        assert (ids is not None) == expected and go["valid"] is expected, label
        assert result.returncode == (0 if expected else 2), label
        if expected:
            assert list(ids) == go["verified_delegation_ids"]
        outcomes[label] = go["decision"]
    return outcomes


async def depth(env):
    def samples():
        return {"verify": [], "accept": [], "ed25519": []}

    cases = {}
    boundaries = {}
    for n in (1, 5, 10):
        chain, keys = env.chain(
            principals=("org:acme", *(f"agent:{i}" for i in range(n))),
            ceilings=[(200, 200)],
            overrides={i: {"max_hops": n} for i in range(n)},
        )
        params = {
            "trusted_root_keys": {"root-key": env.root.public_jwk()},
            "expected_root_issuer": "org:acme",
            "required_action": "payment:create",
            "required_resource": "account:123",
            "expected_audience": "payments-api",
        }
        # Isolate Ed25519 cost with public keys and JCS bytes prepared outside the timer.
        signatures = [
            (
                keys[i].private.public_key(),
                base64.urlsafe_b64decode(e["signature"] + "=="),
                canonicalize_json(e["payload"]),
            )
            for i, e in enumerate(chain)
        ]
        go_input = {
            "chain": chain,
            "trusted_root_keys": params["trusted_root_keys"],
            "expected_root_issuer": "org:acme",
            "action": "payment:create",
            "resource": "account:123",
            "audience": "payments-api",
            "now": int(time.time()),
        }
        go = json.loads(
            await asyncio.to_thread(
                subprocess.check_output,
                [os.environ["ADAE_GO_VERIFY"]],
                input=json.dumps(go_input).encode(),
                timeout=15,
            )
        )
        assert go["valid"] and go["verified_delegation_ids"] == [
            e["payload"]["id"] for e in chain
        ]
        assert (
            list(verify_delegation_chain(chain, **params))
            == go["verified_delegation_ids"]
        )
        boundaries[n] = await validity_boundaries(chain, params, go_input)
        cases[n] = chain, params, signatures, samples()
    for i in range(101):  # rotate order, discard one warmup per depth
        for j in range(3):
            chain, params, signatures, data = cases[(1, 5, 10)[(i + j) % 3]]
            start = time.perf_counter_ns()
            for pub, sig, msg in signatures:
                pub.verify(sig, msg)
            middle = time.perf_counter_ns()
            assert len(verify_delegation_chain(chain, **params)) == len(chain)
            end = time.perf_counter_ns()
            epoch = await env.ledger.get_revocation_epoch(tenant_id=env.tenant)
            start_pg = time.perf_counter_ns()
            receipt = await env.accept(chain, amount=1, currency="USD", epoch=epoch)
            finish = time.perf_counter_ns()
            assert receipt["accepted_actions"] == 1
            if i:
                for key, elapsed in [
                    ("ed25519", middle - start),
                    ("verify", end - middle),
                    ("accept", finish - start_pg),
                ]:
                    data[key].append(elapsed)
    return {
        n: dict(
            samples=100,
            signature_bytes=n * 64,
            chain_bytes=len(canonicalize_json(chain)),
            go_verified_ids=n,
            python_go_validity_window=boundaries[n],
            **{k + "_ms": percentile_ms(v) for k, v in data.items()},
        )
        for n, (chain, _, _, data) in cases.items()
    }


async def resilience(env, conn):
    chain, _ = env.chain()

    async def send(chain, now, epoch):
        return await env.ledger.accept_request(
            tenant_id=env.tenant,
            consumer_id=env.consumer,
            delegation_chain=chain,
            epoch_claim=epoch,
            action={
                "action": "payment:create",
                "resource": "account:123",
                "audience": "payments-api",
                "amount_minor": 1,
                "currency": "USD",
                "principal_subject": chain[-1]["payload"]["delegatee"],
                "oauth_client_id": "agent-client",
            },
            verification=verification_record(env.tenant, env.consumer),
            nonce=uuid.uuid4().hex,
            nonce_expires_at=datetime.now(UTC) + timedelta(minutes=2),
            now=now,
        )

    results = {}

    async def denied(name, call, reason):
        try:
            await call
        except (RequestDenied, LedgerRejected) as exc:
            assert exc.reason == reason, (name, exc.reason)
            results[name] = exc.reason
        else:
            raise AssertionError(f"{name} accepted")
        assert counts(conn, env.tenant) == [0] * 5 and not usage(conn, env.tenant)

    for offset in (-3600, 3600):
        # Both application verifier and issuer agree on the wrong instant; the ledger has its own clock.
        shifted = datetime.now(UTC) + timedelta(seconds=offset)
        local, _ = env.chain(now=shifted, lifetime=timedelta(minutes=10))
        await denied(
            f"issuer_and_verifier_{offset}s",
            send(local, shifted, await env.epoch()),
            "delegation_expired",
        )
        await denied(
            f"verifier_only_{offset}s",
            send(chain, shifted, await env.epoch()),
            "invalid_delegation_chain",
        )
    for offset in (-8, 8):
        epoch = await env.epoch()
        await denied(
            f"observation_{offset}s",
            send(
                chain,
                None,
                RevocationEpochClaim(epoch.epoch, epoch.observed_at + offset),
            ),
            "revocation_epoch_stale",
        )

    for mode in ("disconnect", "stale", "brief"):
        epoch = await env.epoch()
        with conn.transaction():
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s||':ada-revocation-epoch',0))",
                (env.tenant,),
            )
            task = asyncio.create_task(
                env.accept(chain, amount=1, currency="USD", epoch=epoch)
            )
            deadline = time.monotonic() + 4
            while True:
                row = conn.execute(
                    "SELECT pid FROM pg_locks WHERE NOT granted AND locktype='advisory' "
                    "AND pg_backend_pid()=ANY(pg_blocking_pids(pid))"
                ).fetchone()
                if row:
                    break
                if time.monotonic() >= deadline or task.done():
                    raise AssertionError(
                        "acceptance did not reach the held tenant lock"
                    )
                await asyncio.sleep(0.01)
            start = time.perf_counter()
            if mode == "disconnect":
                assert conn.execute("SELECT pg_terminate_backend(%s)", row).fetchone()[
                    0
                ]
                try:
                    await asyncio.wait_for(task, 3)
                except psycopg.OperationalError:
                    pass
                else:
                    raise AssertionError("disconnected transaction returned success")
            else:
                await asyncio.sleep(6.1 if mode == "stale" else 0.1)
                assert not task.done()
        if mode == "stale":
            await denied("lock_wait_beyond_freshness", task, "revocation_epoch_stale")
        elif mode == "disconnect":
            results["connection_lost_before_commit"] = "unavailable"
            assert counts(conn, env.tenant) == [0] * 5 and not usage(conn, env.tenant)
        else:
            assert (await task)["accepted_actions"] == 1
            assert counts(conn, env.tenant) == [1] * 5 and usage(conn, env.tenant) == [
                (1, 1)
            ] * len(chain)
        results[mode + "_after_lock_observed_ms"] = round(
            (time.perf_counter() - start) * 1000, 2
        )
    return results


async def outage(env, conn):
    """Close the lab client pool's physical sessions and refuse every reconnect."""
    chain, _ = env.chain()
    receipt = await env.accept(chain, amount=1, currency="USD")
    cached = await env.epoch()
    before = counts(conn, env.tenant)
    assert before == [1] * 5
    # Only this freshly created test database is affected. Keep the control connection open.
    db = psycopg.sql.Identifier(conn.info.dbname)
    denied = {}
    with psycopg.connect(
        os.environ["ADA_TEST_BASE_DATABASE_URL"], autocommit=True
    ) as control:
        control.execute(
            psycopg.sql.SQL("ALTER DATABASE {} ALLOW_CONNECTIONS false").format(db)
        )
        try:
            terminated = conn.execute(
                "SELECT pg_terminate_backend(pid,2000) FROM pg_stat_activity "
                "WHERE datname=current_database() AND application_name='adae_edge_runtime'"
            ).fetchall()
            assert terminated and all(row[0] for row in terminated)
            for name, operation in [
                (
                    "accept_with_cached_epoch",
                    lambda: env.accept(chain, amount=1, currency="USD", epoch=cached),
                ),
                (
                    "claim_durable_receipt",
                    lambda: env.claim(receipt, chain[-1]["payload"]["delegatee"]),
                ),
            ]:
                try:
                    await asyncio.wait_for(operation(), 5)
                except (psycopg.OperationalError, PoolTimeout) as exc:
                    denied[name] = type(exc).__name__
                else:
                    raise AssertionError(f"{name} succeeded while disconnected")
            assert counts(conn, env.tenant) == before and usage(conn, env.tenant) == [
                (1, 1)
            ] * len(chain)
            assert conn.execute(
                "SELECT count(*) FROM public.ada_action_execution_attempts WHERE tenant_id=%s",
                (env.tenant,),
            ).fetchone() == (0,)
        finally:
            control.execute(
                psycopg.sql.SQL("ALTER DATABASE {} ALLOW_CONNECTIONS true").format(db)
            )
    # Connection replenishment backs off after refused connections. Wait for the pool to recover.
    for _ in range(20):
        try:
            await env.epoch()
            break
        except (psycopg.OperationalError, PoolTimeout):
            continue
    claim = await env.claim(receipt, chain[-1]["payload"]["delegatee"])
    assert claim["status"] == "claimed"
    return {
        "during_outage": denied,
        "new_execution_attempts_during_outage": 0,
        "after_reconnect": claim["status"],
    }


async def measure(dsn):
    from test_request_path_postgres import CONSUMER, Env

    admin = PostgresLedger(dsn, receipt_signer=RECEIPT_SIGNER)
    runtime = PostgresLedger(
        psycopg.conninfo.make_conninfo(
            dsn, options="-c role=service_role", application_name="adae_edge_runtime"
        ),
        receipt_signer=RECEIPT_SIGNER,
        pool_factory=partial(AsyncConnectionPool, timeout=1),
    )

    async def setup():
        tenant = new_tenant(dsn)
        root = KeySigner("root-key")
        add_trust_anchor(
            dsn,
            tenant,
            key_type="root_authority",
            subject="org:acme",
            jwk=root.public_jwk(),
        )
        ack = await register_consumer(admin, tenant, CONSUMER)
        env = Env(runtime, tenant, root, ack)
        env.consumer = CONSUMER
        return env

    await admin.open()
    await runtime.open()
    try:
        matched = {}
        for trace_file in ("state-trace.json", "execution-trace.json"):
            trace = json.loads(Path(__file__).with_name(trace_file).read_text())
            with tempfile.TemporaryDirectory() as tmp:
                run_trace(trace, Path(tmp) / "ledger.sqlite")
            with psycopg.connect(dsn, autocommit=True) as conn:
                env = await setup()
                fixture = trace["fixture"]
                chain, _ = env.chain(
                    principals=("org:acme", "agent:parent", "agent:child"),
                    ceilings=[(20, fixture["spend_limit_per_envelope"])],
                )
                receipts = {}
                for step in trace["steps"]:
                    if step["op"] == "revoke_root_and_ack":
                        await revoke(admin, env.tenant, delegation_digest(chain[0]))
                        await ack_all(admin, env.tenant, CONSUMER, env.ack)
                        result = "revoked_root"
                    elif step["op"] == "accept":
                        try:
                            receipt = await env.accept(
                                chain,
                                nonce=step["nonce"].ljust(24, "_"),
                                amount=step["amount"],
                                currency="USD",
                            )
                            receipts[step["nonce"]] = receipt
                            result = "accepted"
                        except ReplayDetected:
                            result = "replay"
                        except LedgerRejected as exc:
                            result = exc.reason
                    elif step["op"] == "claim":
                        try:
                            claim = await env.claim(
                                receipts[step["nonce"]],
                                chain[-1]["payload"]["delegatee"],
                            )
                            result = claim["status"]
                        except ReplayDetected:
                            result = "replay"
                        except LedgerRejected as exc:
                            if "revoked" not in str(exc.__cause__).lower():
                                raise
                            result = "revoked"
                    elif step["op"] == "complete_indeterminate":
                        done = await runtime.complete_action_execution(
                            tenant_id=env.tenant,
                            action_jti=receipts[step["nonce"]]["action_jti"],
                            status="indeterminate",
                            result={"reason": "unknown provider outcome"},
                        )
                        result = done["status"]
                    else:
                        raise ValueError(step["op"])
                    assert result == step["result"], (step, result)
                    assert counts(conn, env.tenant) == [step["accepted"]] * 5
                    assert usage(conn, env.tenant) == [
                        (step["accepted"], step["spend_per_hop"])
                    ] * len(chain)
                    if "attempts" in step:
                        attempts = dict(
                            conn.execute(
                                "SELECT action_jti,status FROM public.ada_action_execution_attempts WHERE tenant_id=%s",
                                (env.tenant,),
                            )
                        )
                        assert attempts == {
                            receipts[n]["action_jti"]: status
                            for n, status in step["attempts"].items()
                        }
            matched[trace_file] = len(trace["steps"])
        with psycopg.connect(dsn, autocommit=True) as conn:
            return {
                "reference_commit": (
                    await asyncio.to_thread(
                        subprocess.check_output, ["git", "rev-parse", "HEAD"], text=True
                    )
                ).strip(),
                "harness_sha256": {
                    p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in sorted(Path(__file__).parent.glob("*"))
                    if p.suffix in {".json", ".py"}
                },
                "go_toolchain": (
                    await asyncio.to_thread(
                        subprocess.check_output, ["go", "version"], text=True
                    )
                ).strip(),
                "postgres": conn.execute("SHOW server_version").fetchone()[0],
                "sqlite": sqlite3.sqlite_version,
                "python": platform.python_version(),
                "cryptography": version("cryptography"),
                "trace_steps_matched": matched["state-trace.json"],
                "execution_steps_matched": matched["execution-trace.json"],
                "depth": await depth(await setup()),
                "resilience": await resilience(await setup(), conn),
                "outage": await outage(await setup(), conn),
            }
    finally:
        await runtime.close()
        await admin.close()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions must be enabled")
    base = os.environ["ADA_TEST_BASE_DATABASE_URL"]
    database = create_layout_database(base, prefix="adae_edge_proof")
    try:
        os.environ["ADA_TEST_DATABASE_URL"] = database
        print(json.dumps(asyncio.run(measure(database)), indent=2))
    finally:
        drop_layout_database(base, database)
