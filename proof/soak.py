"""Paced synthetic ledger traffic. This measures database authorization, not mTLS."""

import asyncio
import math
import os
import time
from collections import Counter
from datetime import UTC, datetime, timedelta

import psycopg
from test_postgres_concurrency import DSN, new_tenant

from ada_ledger.canonical_json import sha256_json
from ada_ledger.postgres import LedgerRejected, PostgresLedger


async def run():
    tenants = [new_tenant(), new_tenant()]
    root, child = "a" * 64, "b" * 64
    ledger = PostgresLedger(DSN)
    before = len(os.listdir("/proc/self/fd"))
    await ledger.open()
    counts = Counter()
    latency = []
    cutoff = False
    until = datetime.now(UTC) + timedelta(minutes=5)
    consumer = "spiffe://example.org/ns/prod/adae-executor"

    async def submit(i):
        group = i % 2
        jti = f"proof-{i}"
        started_after = cutoff
        start = time.perf_counter_ns()
        try:
            await ledger.consume_authorized_action(
                tenant_id=tenants[group],
                nonce=f"proof-nonce-{i:08}",
                nonce_expires_at=until,
                action={
                    "expires_at": int(until.timestamp()),
                    "dependency_digests": [root, child],
                    "jti": jti,
                    "agent_id": "agent:payments",
                    "delegation_digest": child,
                    "amount_minor": 1,
                    "currency": "USD",
                    "action": "payment:create",
                    "resource": "proof",
                },
                delegations=[
                    {
                        "delegation_digest": root,
                        "max_spend_minor": 20 if group else 6000,
                        "currency": "USD",
                    },
                    {
                        "delegation_digest": child,
                        "max_spend_minor": 6000,
                        "currency": "USD",
                    },
                ],
                consumer_id=consumer,
                revoked_digests=[root, child],
                verification={
                    "bundle_digest": sha256_json(jti),
                    "profile_version": "proof",
                    "trust_policy_version": "proof",
                    "result_digest": sha256_json({}),
                    "result_json": {},
                    "spiffe_identity": {
                        "spiffe_id": consumer,
                        "svid_expires_at": int(until.timestamp()),
                        "svid_audience": ["adae-mcp-executor"],
                    },
                },
            )
        except LedgerRejected as exc:
            if group and "max_spend_minor ceiling exceeded" in str(exc.__cause__):
                counts["budget_denied"] += 1
            elif not group and "delegation nodes are revoked" in str(exc):
                counts["revoked_denied"] += 1
            else:
                raise
        else:
            counts[["active_accepted", "budget_accepted"][group]] += 1
            if not group and started_after:
                raise AssertionError("accepted after revocation committed")
        latency.append((time.perf_counter_ns() - start) / 1e6)

    try:
        begin = time.monotonic()
        for batch in range(1200):
            await asyncio.sleep(max(0, begin + batch / 10 - time.monotonic()))
            work = [submit(batch * 5 + j) for j in range(5)]
            if batch == 600:

                async def revoke():
                    nonlocal cutoff
                    await ledger.append_revocation_event(
                        tenant_id=tenants[0],
                        expected_epoch=0,
                        revoked_digest=root,
                        reason_code="security_test",
                        effective_at=datetime.now(UTC),
                        event_digest=sha256_json(tenants[0]),
                        signed_event="test-signed-revocation-event",
                    )
                    cutoff = True

                work.append(revoke())
            await asyncio.gather(*work)
        await asyncio.sleep(max(0, begin + 120 - time.monotonic()))
        elapsed = time.monotonic() - begin
    finally:
        await ledger.close()
    assert counts["budget_accepted"] == 20 and counts["budget_denied"] == 2980
    assert counts["active_accepted"] >= 1500 and counts["revoked_denied"] >= 1497
    with psycopg.connect(DSN) as db:
        for tenant, key in zip(
            tenants, ("active_accepted", "budget_accepted"), strict=True
        ):
            assert db.execute(
                "SELECT calls,spend_minor FROM public.ada_delegation_usage WHERE tenant_id=%s AND delegation_digest=%s",
                (tenant, root),
            ).fetchone() == (counts[key], counts[key])
            assert (
                db.execute(
                    "SELECT count(*) FROM public.ada_accepted_actions WHERE tenant_id=%s",
                    (tenant,),
                ).fetchone()[0]
                == counts[key]
            )
    delta = len(os.listdir("/proc/self/fd")) - before
    assert delta == 0, f"client FD delta: {delta}"
    return {
        "counts": counts,
        "completed": len(latency),
        "elapsed_s": elapsed,
        "rate": len(latency) / elapsed,
        "client_fd_delta": delta,
        "latency_ms": {
            f"p{p}": sorted(latency)[math.ceil(len(latency) * p / 100) - 1]
            for p in (50, 95, 99)
        },
    }
