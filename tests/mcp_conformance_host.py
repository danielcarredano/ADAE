from __future__ import annotations

"""Loopback-only, synthetic OAuth host for official MCP protocol conformance tests."""

import time
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

import uvicorn
from mcp.server.auth.provider import AccessToken
from mcp.server.mcpserver import Context, MCPServer, Resolve, Sample
from mcp_types import CreateMessageResult, SamplingMessage, TextContent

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
    """Wire conformance tests must never reach authorization state."""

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


def _sample_fixture() -> Sample:
    return Sample(
        messages=[SamplingMessage(role="user", content=TextContent(type="text", text="Test"))],
        max_tokens=1,
    )


def add_conformance_fixtures(server: MCPServer) -> None:
    """Register the official runner's diagnostic tools only on this test host."""

    @server.tool()
    def test_missing_capability(
        result: Annotated[CreateMessageResult, Resolve(_sample_fixture)],
    ) -> str:
        """Require client sampling through the SDK's resolver."""
        return result.model

    def added_fixture() -> str:
        """Return a synthetic value for the list mutation fixtures."""
        return "Conformance fixture"

    prompt_added = False
    tool_added = False

    @server.tool()
    async def test_trigger_prompt_change(ctx: Context) -> str:
        """Toggle a synthetic prompt and notify current subscribers."""
        nonlocal prompt_added
        name = "conformance_added_prompt"
        if prompt_added:
            server.remove_prompt(name)
        else:
            server.prompt(name=name)(added_fixture)
        prompt_added = not prompt_added
        await ctx.notify_prompts_changed()
        return name

    @server.tool()
    async def test_trigger_tool_change(ctx: Context) -> str:
        """Toggle a synthetic tool and notify current subscribers."""
        nonlocal tool_added
        name = "conformance_added_tool"
        if tool_added:
            server.remove_tool(name)
        else:
            server.add_tool(added_fixture, name=name)
        tool_added = not tool_added
        await ctx.notify_tools_changed()
        return name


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
    add_conformance_fixtures(server)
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
