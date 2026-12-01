from __future__ import annotations

"""Loopback-only, synthetic OAuth host for official MCP protocol conformance tests."""

import time
from collections.abc import Awaitable, Callable
from typing import Any

import uvicorn

from mcp.server.auth.provider import AccessToken

from ada_ledger.mcp_server import create_adae_mcp_server


HOST = "127.0.0.1"
PORT = 3001
RESOURCE_URL = f"http://{HOST}:{PORT}/mcp"
ISSUER_URL = f"http://{HOST}:{PORT}/issuer"
TOKEN_VALUE = "adae-ci-only-synthetic-bearer-token"


class SyntheticTokenVerifier:
    """Accept only one short-lived token, valid solely in this local test host."""

    async def verify_token(self, token: str) -> AccessToken | None:
        if token != TOKEN_VALUE:
            return None
        return AccessToken(
            token=token,
            client_id="adae-ci-conformance-client",
            scopes=["adae:connect", "adae:authorize", "adae:revocation:read"],
            expires_at=int(time.time()) + 300,
            resource=RESOURCE_URL,
            subject="adae-ci-test-subject",
            claims={"tenant_id": "adae-ci-test-tenant"},
        )


class SideEffectForbiddenBackend:
    """A protocol listing/initialization must never reach authorization state."""

    async def authorize_action(self, request: Any) -> Any:
        raise RuntimeError("MCP protocol conformance must not invoke action authorization")

    async def check_revocation(self, request: Any) -> Any:
        raise RuntimeError("MCP protocol conformance must not invoke revocation state")


class InjectSyntheticBearer:
    """Inject synthetic authorization only inside this loopback-only test process."""

    def __init__(self, app: Callable[..., Awaitable[None]]) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and scope.get("path") == "/mcp":
            headers = list(scope.get("headers", []))
            if not any(name.lower() == b"authorization" for name, _ in headers):
                headers.append(
                    (b"authorization", f"Bearer {TOKEN_VALUE}".encode("ascii"))
                )
            scope = {**scope, "headers": headers}
        await self.app(scope, receive, send)


def main() -> None:
    """Serve ADAE's real MCP server on loopback with synthetic test-only auth."""
    server = create_adae_mcp_server(
        backend=SideEffectForbiddenBackend(),
        token_verifier=SyntheticTokenVerifier(),
        issuer_url=ISSUER_URL,
        resource_server_url=RESOURCE_URL,
        version="0.20.0",
        allow_insecure_localhost=True,
    )
    app = InjectSyntheticBearer(server.streamable_http_app())
    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        lifespan="on",
        proxy_headers=False,
        access_log=False,
        log_level="warning",
    )


if __name__ == "__main__":
    main()
