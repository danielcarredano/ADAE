"""Faults confined to the disposable lab's database, Unix socket and adapter."""

import asyncio
import json
import sys
from pathlib import Path

import psycopg

from ada_ledger.execution import PaymentReferenceExecutor
from ada_ledger.interop import verify_jwt_svid


class LostResponse(PaymentReferenceExecutor):
    lose_response = False
    calls = 0

    async def execute(self, **kwargs):
        self.calls += 1
        outcome = await super().execute(**kwargs)
        if self.lose_response:
            raise TimeoutError("simulated response lost after applying the payment")
        return outcome


class FreshIdentity:
    def __init__(self, socket, jwt_file, audience):
        self.socket, self.jwt_file, self.audience = socket, jwt_file, audience
        self.failed = 0

    async def get_verified_svid(self):
        child = await asyncio.create_subprocess_exec(
            "setpriv",
            "--reuid",
            "2202",
            "--regid",
            "2202",
            "--clear-groups",
            sys.executable,
            str(Path(__file__).with_name("walkthrough.py")),
            "jwt-snapshot",
            "--socket",
            str(self.socket),
            "--output",
            str(self.jwt_file),
        )
        try:
            status = await asyncio.wait_for(child.wait(), 15)
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()
        if status:
            self.failed += 1
            raise RuntimeError("workload identity refresh failed")
        snapshot = json.loads(self.jwt_file.read_text())
        return verify_jwt_svid(
            snapshot["token"],
            trust_domain="example.org",
            bundle=snapshot["bundle"],
            audience=self.audience,
        )


async def interrupt_acceptance(dsn, tenant, request):
    # Hold the SAME tenant lock that v4 acceptance acquires inside its transaction.
    # Terminate only this fixture's backend, after observing it waiting on our lock.
    async with await psycopg.AsyncConnection.connect(dsn) as control:

        async def counts():
            cursor = await control.execute(
                """SELECT (SELECT count(*) FROM ada_request_nonces WHERE tenant_id=%s),
                          (SELECT count(*) FROM ada_accepted_actions WHERE tenant_id=%s),
                          (SELECT coalesce(sum(spend_minor),0) FROM ada_delegation_usage WHERE tenant_id=%s)""",
                (tenant, tenant, tenant),
            )
            return await cursor.fetchone()

        before = await counts()
        await control.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s::uuid::text || ':ada-revocation-epoch',0))",
            (tenant,),
        )
        pending = asyncio.create_task(request())
        try:
            async with asyncio.timeout(10):
                while True:
                    await control.execute("SELECT pg_stat_clear_snapshot()")
                    waiting = await control.execute("""
                        SELECT pid FROM pg_stat_activity WHERE datname=current_database()
                        AND application_name='adae-walkthrough-runtime'
                        AND pg_backend_pid()=ANY(pg_blocking_pids(pid))""")
                    row = await waiting.fetchone()
                    if row:
                        killed = await control.execute(
                            "SELECT pg_terminate_backend(%s)", (row[0],)
                        )
                        assert (await killed.fetchone())[0]
                        break
                    await asyncio.sleep(0.02)
            assert await pending == (503, {"status": "unavailable"})
            assert await counts() == before
        finally:
            if not pending.done():
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
