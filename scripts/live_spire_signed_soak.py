"""Disposable signed v4 acceptance traffic during live SPIRE CA rollover."""
from __future__ import annotations

import asyncio
import json
import math
import os
import secrets
import time
import uuid
from collections import Counter
from contextlib import AsyncExitStack
from datetime import UTC, datetime, timedelta

import psycopg
import requests

from ada_ledger.canonical_json import canonicalize_json, sha256_json
from ada_ledger.connection_guard import (
    TransportIdentity,
    certificate_thumbprint,
    spiffe_id_from_certificate,
)
from ada_ledger.delegation import delegation_digest
from ada_ledger.http_signatures import sign_http_message
from ada_ledger.interop import verify_jwt_svid
from ada_ledger.postgres import LedgerRejected, PostgresLedger
from ada_ledger.request_path import RequestDenied
from ada_ledger.spiffe_workload_api import SpiffeWorkloadApiClient

CLIENT = "spiffe://example.org/ns/production/sa/adae-outbound-client"
SERVER = "spiffe://example.org/ns/production/sa/adae-inbound-server"
AUDIENCE = "adae-action-api"
ACTION = "payment.create"
RESOURCE = "account:123"
DURATION = 120
WORKERS = 5
BATCHES = DURATION * 10
CAP = 20


async def fetch_jwt(socket):
    api = SpiffeWorkloadApiClient(socket_path=socket, spiffe_id=CLIENT)
    try:
        await api.start()
        token, bundle = await api.fetch(audience=AUDIENCE)
        return {"token": token, "bundle": bundle}
    finally:
        await api.close()


async def _close(writer):
    writer.close()
    await writer.wait_closed()


async def run_soak(dsn, server_context, client_context, args, read_response):
    # The parent stages only these helpers and source files for the isolated lab.
    from adae_testkit import (
        RECEIPT_SIGNER,
        KeySigner,
        ack_all,
        add_trust_anchor,
        build_chain,
        new_tenant,
        register_consumer,
        revoke,
    )

    def fd_count():
        return len(os.listdir("/proc/self/fd"))

    initial_fds = fd_count()
    tenant = new_tenant(dsn)
    root = KeySigner("soak-root")
    add_trust_anchor(dsn, tenant, key_type="root_authority", subject="org:acme", jwk=root.public_jwk())
    with psycopg.connect(dsn) as db:
        db.execute("INSERT INTO public.ada_tenant_trust_domains(trust_domain,tenant_id) VALUES (%s,%s)",
                   ("example.org", tenant))
    chains = {
        group: build_chain(root_signer=root, principals=("org:acme", "agent:a", "agent:b", CLIENT),
                           actions=(ACTION,), resources=(RESOURCE,), audience=(AUDIENCE,),
                           ceilings=[(BATCHES * WORKERS, limit)] * 3)
        for group, limit in (("active", BATCHES * WORKERS), ("limited", CAP))
    }
    jwt_material = json.loads(args.jwt_snapshot.read_text(encoding="utf-8"))
    admin = PostgresLedger(dsn, receipt_signer=RECEIPT_SIGNER)
    runtime = PostgresLedger(psycopg.conninfo.make_conninfo(dsn, options="-c role=service_role"),
                             receipt_signer=RECEIPT_SIGNER, max_size=12)
    tasks = set()
    counts = Counter()
    overlap = Counter()
    latencies = []
    errors = []
    async with AsyncExitStack() as resources:
        await admin.open()
        resources.push_async_callback(admin.close)
        await runtime.open()
        resources.push_async_callback(runtime.close)
        ack = await register_consumer(admin, tenant, CLIENT)
        await ack_all(admin, tenant, CLIENT, ack)

        async def serve(reader, writer):
            peer = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
            identity = TransportIdentity(str(writer.get_extra_info("peername")),
                                         spiffe_id_from_certificate(peer), certificate_thumbprint(peer))
            try:
                while head := await reader.readline():
                    if head != b"POST /actions HTTP/1.1\r\n":
                        raise ValueError("unexpected lab request line")
                    headers = {}
                    async with asyncio.timeout(5):
                        while (line := await reader.readline()) != b"\r\n":
                            name, value = line.decode("ascii").split(":", 1)
                            name = name.lower()
                            if name in headers:
                                raise ValueError("duplicate lab header")
                            headers[name] = value.strip()
                        size = int(headers["content-length"])
                        if not 0 < size <= 65536:
                            raise ValueError("unexpected lab request size")
                        body = await reader.readexactly(size)
                    svid = verify_jwt_svid(headers.pop("authorization").removeprefix("Bearer "),
                                           audience=AUDIENCE, trust_domain="example.org",
                                           bundle=jwt_material["bundle"])
                    message = requests.Request("POST", endpoint, data=body, headers=headers).prepare()
                    try:
                        receipt = await runtime.verify_and_consume_http_bundle(
                            message=message, body=body, transport=identity, verified_svid=svid,
                            require_certificate_bound_token=False,
                        )
                        status, result = 200, receipt["action_jti"]
                    except (LedgerRejected, RequestDenied) as exc:
                        status, result = 403, exc.reason
                    payload = json.dumps(result).encode()
                    writer.write(f"HTTP/1.1 {status} Lab\r\nContent-Length: {len(payload)}\r\n\r\n".encode() + payload)
                    await writer.drain()
            except Exception as exc:  # noqa: BLE001 - propagate harness failures to the parent
                errors.append(f"{type(exc).__name__}: {exc}")
            finally:
                await _close(writer)

        def connected(reader, writer):
            # Keep handlers until joined, including completed failures.
            tasks.add(asyncio.create_task(serve(reader, writer)))

        server = await asyncio.start_server(connected, "127.0.0.1", 0, ssl=server_context)
        await resources.enter_async_context(server)
        port = server.sockets[0].getsockname()[1]
        endpoint = f"https://{args.server_name}:{port}/actions"
        async with AsyncExitStack() as clients:
            connections = []
            for _ in range(WORKERS):
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", port, ssl=client_context, server_hostname=args.server_name,
                )
                clients.push_async_callback(_close, writer)
                peer = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                if spiffe_id_from_certificate(peer) != SERVER:
                    raise RuntimeError("unexpected server SPIFFE identity")
                connections.append((reader, writer))

            async def submit(lane, group, epoch, in_overlap, revoked):
                reader, writer = connections[lane]
                chain, keys = chains[group]
                jti = str(uuid.uuid4())
                result = {"request_id": jti}
                body = canonicalize_json({
                    "tenant_id": tenant, "delegation_chain": chain, "revocation_epoch": epoch.as_json(),
                    "action": {"jti": jti, "action": ACTION, "resource": RESOURCE, "audience": AUDIENCE,
                               "amount_minor": 1, "currency": "USD", "principal_subject": CLIENT,
                               "oauth_client_id": "live-soak"},
                    "verification": {"bundle_digest": sha256_json({"soak": jti}), "profile_version": "soak/1",
                                     "trust_policy_version": "lab/1", "result_json": result,
                                     "result_digest": sha256_json(result)},
                })
                message = requests.Request("POST", endpoint, data=body, headers={
                    "Authorization": "Bearer " + jwt_material["token"], "Content-Type": "application/json",
                }).prepare()
                now = datetime.now(UTC).replace(microsecond=0)
                sign_http_message(message, body=body, signer=keys[-1], nonce=secrets.token_urlsafe(24),
                                  created=now, expires=now + timedelta(minutes=2))
                before = time.monotonic()
                writer.write(b"POST /actions HTTP/1.1\r\n" + b"".join(
                    f"{k}: {v}\r\n".encode("ascii") for k, v in message.headers.items()) + b"\r\n" + body)
                await writer.drain()
                status, _, payload = await read_response(reader)
                latencies.append((time.monotonic() - before) * 1000)
                result = json.loads(payload)
                if status == 200 and result == jti and (group == "limited" or not revoked):
                    outcome = group + "_accepted"
                elif status == 403 and group == "active" and revoked and result == "revoked":
                    outcome = "revoked"
                elif status == 403 and group == "limited" and result == "spend_ceiling_exceeded":
                    outcome = result
                else:
                    raise RuntimeError(f"unexpected soak decision: {group=} {revoked=} {status=} {result=}")
                counts[outcome] += 1
                if in_overlap:
                    overlap[outcome] += 1

            start = time.monotonic()
            revoked_epoch = None
            for batch in range(BATCHES):
                await asyncio.sleep(max(0, start + batch / 10 - time.monotonic()))
                if batch == 20:
                    (args.rotation_control / "running").touch()
                in_overlap = (args.rotation_control / "activated").exists()
                if batch == BATCHES // 2:
                    if not in_overlap:
                        raise RuntimeError("CA activation did not overlap soak")
                    revoked_epoch = await revoke(admin, tenant, delegation_digest(chains["active"][0][0]))
                    await ack_all(admin, tenant, CLIENT, ack)
                epoch = await runtime.get_revocation_epoch(tenant_id=tenant)
                await asyncio.gather(*(submit(lane, "limited" if in_overlap and lane >= 3 else "active",
                                              epoch, in_overlap, revoked_epoch is not None)
                                       for lane in range(WORKERS)))
            await asyncio.sleep(max(0, start + DURATION - time.monotonic()))
            elapsed = time.monotonic() - start
        await asyncio.wait_for(asyncio.gather(*tasks), timeout=10)
        if errors:
            raise RuntimeError(f"soak server errors: {errors}")
        if not (len(tasks) == WORKERS and len(latencies) == WORKERS * BATCHES
                and 0 < sum(overlap.values()) < len(latencies)
                and overlap["active_accepted"] > 0
                and counts["limited_accepted"] == overlap["limited_accepted"] == CAP
                and overlap["spend_ceiling_exceeded"] > 0 and overlap["revoked"] > 0):
            raise RuntimeError(f"incomplete soak coverage: {counts=}, {overlap=}")
        with psycopg.connect(dsn) as db:
            accepted = counts["active_accepted"] + CAP
            durable = db.execute(
                "SELECT count(*), count(DISTINCT action_jti) FROM public.ada_accepted_actions WHERE tenant_id=%s",
                (tenant,),
            ).fetchone()
            if durable != (accepted, accepted):
                raise RuntimeError(f"unexpected durable receipt totals: {durable}")
            for group, (chain, _) in chains.items():
                for digest in map(delegation_digest, chain):
                    usage = db.execute(
                        "SELECT calls, spend_minor FROM public.ada_delegation_usage "
                        "WHERE tenant_id=%s AND delegation_digest=%s", (tenant, digest),
                    ).fetchone()
                    expected = counts[group + "_accepted"]
                    if usage != (expected, expected):
                        raise RuntimeError(f"unexpected durable usage: {group} {usage}")
            postgres = db.execute("SHOW server_version").fetchone()[0]
    fd_delta = fd_count() - initial_fds
    if fd_delta != 0:
        raise RuntimeError(f"lab server/client FD change after shutdown: {fd_delta}")
    ordered = sorted(latencies)
    return {
        "status": "passed", "requests": len(ordered), "duration_s": elapsed, "postgres": postgres,
        "rate_per_second": len(ordered) / elapsed, "connections": WORKERS,
        "during_new_root_overlap": sum(overlap.values()), "overlap_decisions": dict(overlap),
        "decisions": dict(counts), "accepted": accepted, "limited_spend_minor": CAP,
        "ancestor_revocation_epoch": revoked_epoch, "accepted_after_ancestor_revocation": 0,
        "duplicate_durable_action_ids": 0, "lab_process_fd_delta": fd_delta,
        "latency_ms": {f"p{p}": ordered[math.ceil(len(ordered) * p / 100) - 1] for p in (50, 95, 99)},
        "scope": "signed v4 acceptance over persistent mTLS; credentials issued to separate SPIRE workload UIDs",
        "limits": "Both endpoints run in the lab harness process; FD check excludes SPIRE and PostgreSQL. "
                  "The soak uses existing TLS sessions through root overlap. Fresh handshakes after pruning are separate probes.",
    }


if __name__ == "__main__":
    import sys

    print(json.dumps(asyncio.run(fetch_jwt(sys.argv[1]))))
