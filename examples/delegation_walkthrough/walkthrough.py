"""Disposable walkthrough of live SPIRE identity, v4 ledger, execution and evidence.

This lab uses test-only tenant roots, a synthetic witness and a simulated tool.
It is not a production host, a third-party witness, or an MCP protocol server.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import ssl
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
from mcp import Client
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

from ada_ledger.canonical_json import canonicalize_json, sha256_json
from ada_ledger.connection_guard import (
    TransportIdentity,
    certificate_thumbprint,
    spiffe_id_from_certificate,
)
from ada_ledger.delegation import delegation_digest
from ada_ledger.execution import ExecutionGateway, PaymentReferenceExecutor
from ada_ledger.http_signatures import sign_http_message
from ada_ledger.interop import verify_jwt_svid
from ada_ledger.mcp_server import ADAE_SCOPE_EXECUTE, create_adae_mcp_server
from ada_ledger.postgres import LedgerRejected, PostgresLedger
from ada_ledger.signing import LocalEd25519Signer
from ada_ledger.spiffe_workload_api import SpiffeWorkloadApiClient
from ada_ledger.transparency import create_witness_checkpoint

CLIENT = "spiffe://example.org/ns/production/sa/adae-outbound-client"
AUDIENCE = "adae-action-api"
ACTION = "payment.create"
RESOURCE = "account:123"
TOOL_AUDIENCE = "adae://payments/reference"
MCP_RESOURCE = "https://adae.example.invalid/mcp"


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


async def run(server_dir: Path, client_dir: Path, jwt_file: Path, output: Path) -> None:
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
    admin = PostgresLedger(dsn, receipt_signer=signer)
    restricted_dsn = psycopg.conninfo.make_conninfo(dsn, options="-c role=service_role")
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
        payment = PaymentReferenceExecutor()
        gateway = ExecutionGateway(
            ledger=ledger,
            executor_svid=verified,
            executor_svid_audience=AUDIENCE,
            adapters=[payment],
        )

        class UnusedBackend:
            async def authorize_action(self, request):
                raise RuntimeError(
                    "the walkthrough uses the signed HTTP acceptance path"
                )

            async def check_revocation(self, request):
                raise RuntimeError("the walkthrough uses PostgreSQL revocation")

        class NoNetworkTokenVerifier:
            async def verify_token(self, token):
                return None

        mcp_server = create_adae_mcp_server(
            backend=UnusedBackend(),
            token_verifier=NoNetworkTokenVerifier(),
            issuer_url="https://issuer.example.invalid/",
            resource_server_url=MCP_RESOURCE,
            execution_gateway=gateway,
        )
        parameters = {"beneficiary": "local-demo"}
        result = {
            "parameters": parameters,
            "parameters_digest": sha256_json(parameters),
            "executor_spiffe_id": CLIENT,
        }
        verification = {
            "bundle_digest": sha256_json({"fixture": "walkthrough"}),
            "profile_version": "adae-walkthrough/1",
            "trust_policy_version": "local/1",
            "result_json": result,
            "result_digest": sha256_json(result),
        }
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
                    # The local MCP bridge gets a lab-only host-authenticated principal.
                    # The network mTLS and signed request have already been verified above.
                    token = AccessToken(
                        token="local-only",
                        client_id="walkthrough-client",
                        scopes=[ADAE_SCOPE_EXECUTE],
                        resource=MCP_RESOURCE,
                        subject=CLIENT,
                        claims={"sub": CLIENT, "tenant_id": tenant},
                    )
                    context = auth_context_var.set(AuthenticatedUser(token))
                    try:
                        async with Client(mcp_server) as client:
                            outcome = await client.call_tool(
                                "adae_execute_action",
                                {
                                    "action_jti": receipt["action_jti"],
                                    "action_digest": receipt["action_digest"],
                                },
                            )
                    finally:
                        auth_context_var.reset(context)
                    if (
                        not outcome.structured_content
                        or outcome.structured_content.get("executed") is not True
                    ):
                        raise RuntimeError(
                            f"MCP execution failed: {outcome.structured_content}"
                        )
                    captured.append(receipt)
                    response = {
                        "status": "succeeded",
                        "action_jti": receipt["action_jti"],
                    }
                    status = 200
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
            action = {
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

        first = await request()
        if first[0] != 200 or payment.operation_count != 1:
            raise RuntimeError(f"first request did not execute exactly once: {first}")
        bundle = await ledger.get_execution_evidence_bundle(
            tenant_id=tenant, action_jti=captured[0]["action_jti"]
        )
        await revoke(admin, tenant, delegation_digest(chain[0]))
        second = await request()
        if (
            second != (403, {"status": "denied", "reason": "revoked"})
            or payment.operation_count != 1
        ):
            raise RuntimeError(
                f"revoked request reached the tool or was not rejected: {second}"
            )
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
        print("SPIRE mTLS + signed delegation: accepted; MCP simulated tool calls: 1")
        print(
            "Ancestor delegation revoked: next request denied before tool; simulated tool calls: 1"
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
                args.output,
            )
        )


if __name__ == "__main__":
    main()
