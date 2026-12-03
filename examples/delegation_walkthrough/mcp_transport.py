"""Loopback Streamable HTTP with SPIRE mTLS and a locally pinned OAuth issuer."""

import asyncio
import socket
import ssl
import time
from contextlib import asynccontextmanager

import httpx2
import jwt
import uvicorn
from adae_testkit import KeySigner
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from ada_ledger.connection_guard import spiffe_id_from_certificate
from ada_ledger.mcp_server import create_adae_mcp_server
from ada_ledger.oidc import OidcJwksTokenVerifier


@asynccontextmanager
async def execution_client(
    gateway, backend, tenant, subject, server_dir, client_dir, client_ctx
):
    issuer = "https://issuer.example.invalid/"
    signer = KeySigner("lab-issuer")

    class PinnedKey:
        def get_signing_key_from_jwt(self, token):
            if jwt.get_unverified_header(token)["kid"] != signer.kid:
                raise ValueError("unknown issuer key")
            return jwt.PyJWK.from_dict(signer.public_jwk())

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        resource = f"https://localhost:{listener.getsockname()[1]}/mcp"
        verifier = OidcJwksTokenVerifier(
            issuer=issuer,
            jwks_url=issuer + "jwks",
            audience=resource,
            algorithms=("EdDSA",),
            key_resolver=PinnedKey(),
            require_at_jwt_typ=True,
            tenant_resolver=lambda iss, sub, claims: tenant if sub == subject else None,
        )
        server = create_adae_mcp_server(
            backend=backend,
            execution_gateway=gateway,
            issuer_url=issuer,
            resource_server_url=resource,
            token_verifier=verifier,
        )
        # This single-workload lab pins exactly the SPIRE-issued client leaf, so a
        # second certificate from the same CA cannot use the bearer on this listener.
        leaf = x509.load_pem_x509_certificates(
            (client_dir / "svid-chain.pem").read_bytes()
        )[0]
        if spiffe_id_from_certificate(leaf.public_bytes(Encoding.DER)) != subject:
            raise ValueError(
                "registered MCP subject does not match the workload certificate"
            )

        def pin_client(config, default_factory):
            context = default_factory()
            context.load_verify_locations(
                cadata=leaf.public_bytes(Encoding.PEM).decode()
            )
            context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
            return context

        runner = uvicorn.Server(
            uvicorn.Config(
                server.streamable_http_app(),
                log_level="warning",
                ssl_certfile=str(server_dir / "svid-chain.pem"),
                ssl_keyfile=str(server_dir / "svid-key.pem"),
                ssl_context_factory=pin_client,
                ssl_cert_reqs=ssl.CERT_REQUIRED,
                proxy_headers=False,
            )
        )
        task = asyncio.create_task(runner.serve(sockets=[listener]))
        try:
            async with asyncio.timeout(15):
                while not runner.started:
                    if task.done():
                        await task
                        raise RuntimeError("MCP server stopped during startup")
                    await asyncio.sleep(0.02)
            now = int(time.time())
            claims = {
                "iss": issuer,
                "sub": subject,
                "aud": resource,
                "exp": now + 300,
                "iat": now,
                "client_id": "walkthrough-client",
                "scope": "adae:connect adae:execute",
            }

            def issue(audience):
                return jwt.encode(
                    {**claims, "aud": audience},
                    signer.private,
                    algorithm="EdDSA",
                    headers={"kid": signer.kid, "typ": "at+jwt"},
                )

            # Use the other workload's genuine certificate with a valid client bearer.
            wrong_peer = ssl.create_default_context(
                cafile=str(server_dir / "trust-bundle.pem")
            )
            wrong_peer.load_cert_chain(
                server_dir / "svid-chain.pem", server_dir / "svid-key.pem"
            )
            async with httpx2.AsyncClient(verify=wrong_peer, trust_env=False) as other:
                try:
                    await other.post(
                        resource, headers={"Authorization": "Bearer " + issue(resource)}
                    )
                except (httpx2.NetworkError, httpx2.RemoteProtocolError):
                    pass
                else:
                    raise RuntimeError("unregistered MCP certificate reached HTTP")
            async with httpx2.AsyncClient(verify=client_ctx, trust_env=False) as http:
                denied = await http.post(
                    resource, headers={"Authorization": "Bearer " + issue(issuer)}
                )
                if denied.status_code != 401:
                    raise RuntimeError(
                        f"wrong MCP token audience: expected 401, got {denied.status_code}"
                    )
                http.headers["Authorization"] = "Bearer " + issue(resource)
                async with Client(
                    streamable_http_client(resource, http_client=http)
                ) as client:

                    async def execute(receipt):
                        result = await client.call_tool(
                            "adae_execute_action",
                            {
                                key: receipt[key]
                                for key in ("action_jti", "action_digest")
                            },
                        )
                        if result.is_error or not result.structured_content:
                            raise RuntimeError(
                                "MCP tool call did not return an execution decision"
                            )
                        return result.structured_content

                    yield execute
        finally:
            runner.should_exit = True
            await asyncio.wait_for(task, timeout=15)
