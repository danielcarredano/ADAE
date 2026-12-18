"""Disposable walkthrough of live SPIRE identity, v4 ledger, execution and evidence.

This lab uses test-only tenant roots, a synthetic witness and a simulated tool.
It runs a loopback MCP server and does not use third-party infrastructure.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import ssl
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import requests
from adae_testkit import (
    KeySigner,
    ack_all,
    add_trust_anchor,
    build_chain,
    new_tenant,
    register_consumer,
    revoke,
)
from faults import FreshIdentity, LostResponse, interrupt_acceptance
from mcp_transport import execution_client

from ada_ledger.canonical_json import canonicalize_json, sha256_json
from ada_ledger.connection_guard import (
    TransportIdentity,
    certificate_thumbprint,
    spiffe_id_from_certificate,
)
from ada_ledger.delegation import delegation_digest
from ada_ledger.execution import ExecutionGateway
from ada_ledger.http_signatures import sign_http_message
from ada_ledger.interop import verify_jwt_svid
from ada_ledger.postgres import LedgerRejected, PostgresLedger
from ada_ledger.signing import LocalEd25519Signer
from ada_ledger.spiffe_workload_api import SpiffeWorkloadApiClient
from ada_ledger.transparency import create_witness_checkpoint

CLIENT = "spiffe://example.org/ns/production/sa/adae-outbound-client"
AUDIENCE = "adae-action-api"
ACTION = "payment.create"
RESOURCE = "account:123"
TOOL_AUDIENCE = "adae://payments/reference"


async def jwt_snapshot(socket: str, output: Path) -> None:
    api = SpiffeWorkloadApiClient(socket_path=socket, spiffe_id=CLIENT)
    try:
        await api.start()
        token, bundle = await api.fetch(audience=AUDIENCE)
        output.write_text(
            json.dumps({"token": token, "bundle": bundle}), encoding="utf-8"
        )
        output.chmod(0o600)
    finally:
        await api.close()


async def run(
    server_dir: Path, client_dir: Path, jwt_file: Path, agent_socket: Path, output: Path
) -> None:
    dsn = os.environ["ADA_TEST_DATABASE_URL"]
    identity = json.loads(jwt_file.read_text())
    verified = verify_jwt_svid(
        identity["token"],
        trust_domain="example.org",
        bundle=identity["bundle"],
        audience=AUDIENCE,
    )
    if verified.spiffe_id.value != CLIENT:
        raise RuntimeError("unexpected JWT-SVID subject")
    tenant = new_tenant(dsn)
    root = KeySigner("walkthrough-root")
    signer = LocalEd25519Signer("walkthrough-receipt")
    # Pin the policy before generating evidence. Never derive trust anchors from the export.
    output.mkdir(parents=True, exist_ok=True)
    (output / "delegation-policy.json").write_text(
        json.dumps(
            {
                "root_issuer": "org:acme",
                "root_key": root.public_jwk(),
                "receipt_key": signer.public_jwk(),
                "tenant_id": tenant,
                "subject": CLIENT,
                "audience": TOOL_AUDIENCE,
                "action": ACTION,
                "resource": RESOURCE,
            },
            indent=2,
        )
        + "\n"
    )
    admin = PostgresLedger(dsn, receipt_signer=signer)
    restricted_dsn = psycopg.conninfo.make_conninfo(
        dsn, options="-c role=service_role", application_name="adae-walkthrough-runtime"
    )
    ledger = PostgresLedger(restricted_dsn, receipt_signer=signer)
    await admin.open()
    await ledger.open()
    server = None
    try:
        add_trust_anchor(
            dsn,
            tenant,
            key_type="root_authority",
            subject="org:acme",
            jwk=root.public_jwk(),
        )
        with psycopg.connect(dsn) as conn:
            conn.execute(
                "INSERT INTO public.ada_tenant_trust_domains(trust_domain,tenant_id) VALUES(%s,%s)",
                ("example.org", tenant),
            )
        ack = await register_consumer(admin, tenant, CLIENT)
        chain, keys = build_chain(
            root_signer=root,
            principals=("org:acme", "agent:a", "agent:b", CLIENT),
            actions=(ACTION,),
            resources=(RESOURCE,),
            audience=(TOOL_AUDIENCE,),
        )
        payment = LostResponse()
        fresh = FreshIdentity(agent_socket, jwt_file, AUDIENCE)
        gateway = ExecutionGateway(
            ledger=ledger,
            executor_svid=verified,
            executor_svid_audience=AUDIENCE,
            adapters=[payment],
            executor_svid_provider=fresh,
        )

        class UnusedBackend:
            async def authorize_action(self, request):
                raise RuntimeError(
                    "the walkthrough uses the signed HTTP acceptance path"
                )

            async def check_revocation(self, request):
                raise RuntimeError("the walkthrough uses PostgreSQL revocation")

        parameters = {"beneficiary": "local-demo"}
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        server_ctx.load_cert_chain(
            str(server_dir / "svid-chain.pem"), str(server_dir / "svid-key.pem")
        )
        server_ctx.load_verify_locations(cafile=str(server_dir / "trust-bundle.pem"))
        server_ctx.verify_mode = ssl.CERT_REQUIRED
        client_ctx = ssl.create_default_context(
            ssl.Purpose.SERVER_AUTH, cafile=str(client_dir / "trust-bundle.pem")
        )
        client_ctx.load_cert_chain(
            str(client_dir / "svid-chain.pem"), str(client_dir / "svid-key.pem")
        )
        client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        captured = []
        errors = []

        async def handle(reader, writer):
            try:
                tls = writer.get_extra_info("ssl_object")
                peer_der = tls.getpeercert(binary_form=True)
                peer_id = spiffe_id_from_certificate(peer_der)
                transport = TransportIdentity(
                    "lab-connection", peer_id, certificate_thumbprint(peer_der)
                )
                raw_head = await asyncio.wait_for(
                    reader.readuntil(b"\r\n\r\n"), timeout=5
                )
                lines = raw_head.split(b"\r\n")
                method, path, _ = lines[0].decode("ascii").split(" ")
                headers = {}
                for line in lines[1:]:
                    if line:
                        name, value = line.split(b":", 1)
                        key = name.decode("ascii").lower()
                        if key in headers:
                            raise ValueError("duplicate header")
                        headers[key] = value.strip().decode("ascii")
                body = await reader.readexactly(int(headers["content-length"]))
                token = headers.pop("authorization").removeprefix("Bearer ")
                svid = verify_jwt_svid(
                    token,
                    trust_domain="example.org",
                    bundle=identity["bundle"],
                    audience=AUDIENCE,
                )
                message = requests.Request(
                    method,
                    f"https://localhost:{port}{path}",
                    data=body,
                    headers=headers,
                ).prepare()
                try:
                    receipt = await ledger.verify_and_consume_http_bundle(
                        message=message,
                        body=body,
                        transport=transport,
                        verified_svid=svid,
                        require_certificate_bound_token=False,
                    )
                    captured.append(receipt)
                    response = {
                        "status": "accepted",
                        "action_digest": receipt["action_digest"],
                        "action_jti": receipt["action_jti"],
                    }
                    status = 200
                except psycopg.OperationalError:
                    response = {"status": "unavailable"}
                    status = 503
                except LedgerRejected as exc:
                    if exc.reason != "revoked":
                        raise
                    response = {"status": "denied", "reason": exc.reason}
                    status = 403
                encoded = json.dumps(response).encode()
                writer.write(
                    f"HTTP/1.1 {status} OK\r\nContent-Length: {len(encoded)}\r\nConnection: close\r\n\r\n".encode()
                    + encoded
                )
                await writer.drain()
            except Exception as exc:  # noqa: BLE001 - report harness failures
                errors.append(f"{type(exc).__name__}: {exc}")
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_ctx)
        port = server.sockets[0].getsockname()[1]

        async def request():
            await ack_all(admin, tenant, CLIENT, ack)
            epoch = await ledger.get_revocation_epoch(tenant_id=tenant)
            request_id = str(uuid.uuid4())
            result = {
                "request_id": request_id,
                "parameters": parameters,
                "parameters_digest": sha256_json(parameters),
                "executor_spiffe_id": CLIENT,
            }
            verification = {
                "bundle_digest": sha256_json(
                    {
                        "request_id": request_id,
                        "delegation": chain,
                        "parameters": parameters,
                    }
                ),
                "profile_version": "adae-walkthrough/1",
                "trust_policy_version": "local/1",
                "result_json": result,
                "result_digest": sha256_json(result),
            }
            action = {
                "jti": request_id,
                "action": ACTION,
                "resource": RESOURCE,
                "audience": TOOL_AUDIENCE,
                "amount_minor": 25,
                "currency": "USD",
                "parameters": parameters,
                "principal_subject": CLIENT,
                "oauth_client_id": "walkthrough-client",
            }
            body = canonicalize_json(
                {
                    "tenant_id": tenant,
                    "action": action,
                    "delegation_chain": chain,
                    "verification": verification,
                    "revocation_epoch": epoch.as_json(),
                }
            )
            message = requests.Request(
                "POST",
                f"https://localhost:{port}/actions",
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + identity["token"],
                },
            ).prepare()
            now = datetime.now(UTC).replace(microsecond=0)
            sign_http_message(
                message,
                body=body,
                signer=keys[-1],
                nonce=secrets.token_urlsafe(24),
                created=now,
                expires=now + timedelta(minutes=2),
            )
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", port, ssl=client_ctx, server_hostname="localhost"
            )
            peer_der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
            if (
                spiffe_id_from_certificate(peer_der)
                != "spiffe://example.org/ns/production/sa/adae-inbound-server"
            ):
                raise RuntimeError("unexpected server SPIFFE identity")
            wire = (
                b"POST /actions HTTP/1.1\r\n"
                + b"".join(f"{k}: {v}\r\n".encode() for k, v in message.headers.items())
                + b"\r\n"
                + body
            )
            writer.write(wire)
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=10)
            writer.close()
            await writer.wait_closed()
            if errors:
                raise RuntimeError(errors[-1])
            head, response = raw.split(b"\r\n\r\n", 1)
            return int(head.split(b" ")[1]), json.loads(response)

        async with execution_client(
            gateway, UnusedBackend(), tenant, CLIENT, server_dir, client_dir, client_ctx
        ) as execute:
            await interrupt_acceptance(dsn, tenant, request)
            assert not captured and payment.calls == 0
            status, first = await request()
            assert status == 200
            unplugged = agent_socket.with_suffix(".unavailable")
            agent_socket.rename(unplugged)
            try:
                denied = await execute(first)
                assert (
                    not denied["executed"] and fresh.failed == 1 and payment.calls == 0
                )
            finally:
                unplugged.rename(agent_socket)
            assert (await execute(first))["executed"] and payment.calls == 1
            bundle = await ledger.get_execution_evidence_bundle(
                tenant_id=tenant, action_jti=first["action_jti"]
            )

            status, uncertain = await request()
            assert status == 200
            payment.lose_response = True
            lost = await execute(uncertain)
            assert (
                lost["decision"] == "indeterminate"
                and lost["result"]["reason_code"] == "executor_outcome_unknown"
            )
            payment.lose_response = False
            replay = await execute(uncertain)
            assert (
                not replay["executed"]
                and payment.calls == 2
                and payment.operation_count == 2
            )
            timeout_bundle = await ledger.get_execution_evidence_bundle(
                tenant_id=tenant, action_jti=uncertain["action_jti"]
            )
            assert timeout_bundle["attempt"]["status"] == "indeterminate"

            # Exercise both real SDK entry points against this same durable ledger.
            # Each receipt was accepted over mTLS. The host binds the lab caller,
            # never accepting principal or receipt fields from the model.
            from check import ApprovedAction, invoke_claude, invoke_openai

            from ada_ledger.mcp_server import McpPrincipal

            principal = McpPrincipal(tenant, CLIENT, "walkthrough-client", frozenset({"adae:execute"}))

            async def approved():
                code, receipt = await request()
                assert code == 200
                return ApprovedAction(gateway, principal, receipt["action_jti"], receipt["action_digest"])

            sdk_results = {}
            for name, invoke, other in [
                ("openai", invoke_openai, invoke_claude),
                ("claude", invoke_claude, invoke_openai),
            ]:
                action = await approved()
                before = payment.calls
                outcome = await invoke(action, {})
                assert outcome == "succeeded", (name, outcome)
                duplicate = await other(action, {})
                assert duplicate == "replay_denied", (name, duplicate)
                assert payment.calls == before + 1
                record = await ledger.get_execution_evidence_bundle(
                    tenant_id=tenant, action_jti=action.action_jti
                )
                assert record["attempt"]["status"] == "succeeded"
                sdk_results[name] = {
                    "receipt_jws": captured[-1]["receipt_jws"],
                    "status": outcome, "other_sdk": duplicate,
                    "effect_count": payment.calls - before, "bundle": record,
                }

            status, pending = await request()
            assert status == 200
            await revoke(admin, tenant, delegation_digest(chain[0]))
            await ack_all(admin, tenant, CLIENT, ack)
            assert not (await execute(pending))["executed"]
            assert await request() == (403, {"status": "denied", "reason": "revoked"})
            blocked = ApprovedAction(gateway, principal, pending["action_jti"], pending["action_digest"])
            for name, invoke in [("openai", invoke_openai), ("claude", invoke_claude)]:
                decision = await invoke(blocked, {})
                assert decision == "denied", (name, decision)
                sdk_results[name]["after_revocation"] = decision
            assert payment.calls == payment.operation_count == 4
            print("PASS: both SDKs, SPIRE, PostgreSQL, cross-provider replay and revocation")

        witness = KeySigner("walkthrough-witness")
        package = {
            "profile": "adae-witnessed-evidence/1",
            "bundle": bundle,
            "leaf_index": 0,
            "proof": [],
            "checkpoint": create_witness_checkpoint(
                log_id="walkthrough",
                records=[bundle],
                witness_signers={
                    "demo-witness": {"kid": witness.kid, "private_key": witness.private}
                },
            ),
        }
        policy = {
            "trusted_witness_keys": {
                "demo-witness": {witness.kid: witness.public_jwk()}
            },
            "min_quorum": 1,
            "expected_log_id": "walkthrough",
        }
        output.mkdir(parents=True, exist_ok=True)
        for name, obj in [
            ("evidence.json", bundle),
            ("sdk-results.json", sdk_results),
            ("delegation.json", chain),
            ("witnessed-evidence.json", package),
            ("trust-policy.json", policy),
            (
                "signed-receipt.json",
                {"jws": captured[0]["receipt_jws"], "public_key": signer.public_jwk()},
            ),
        ]:
            (output / name).write_text(
                json.dumps(obj, indent=2) + "\n", encoding="utf-8"
            )
        print(
            "PASS: mTLS + signed HTTP acceptance + authenticated network MCP execution"
        )
        print(
            "PASS: database disconnect rollback, SPIRE socket disconnect/recovery, timeout/replay, revocation before claim"
        )
        print("Evidence exported for offline verification.")
    finally:
        if server is not None:
            server.close()
            await server.wait_closed()
        await ledger.close()
        await admin.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    snap = sub.add_parser("jwt-snapshot")
    snap.add_argument("--socket", required=True)
    snap.add_argument("--output", required=True, type=Path)
    demo = sub.add_parser("run")
    demo.add_argument("--server-snapshot", required=True, type=Path)
    demo.add_argument("--client-snapshot", required=True, type=Path)
    demo.add_argument("--jwt-snapshot", required=True, type=Path)
    demo.add_argument("--agent-socket", required=True, type=Path)
    demo.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "jwt-snapshot":
        asyncio.run(jwt_snapshot(args.socket, args.output))
    else:
        asyncio.run(
            run(
                args.server_snapshot,
                args.client_snapshot,
                args.jwt_snapshot,
                args.agent_socket,
                args.output,
            )
        )


if __name__ == "__main__":
    main()
