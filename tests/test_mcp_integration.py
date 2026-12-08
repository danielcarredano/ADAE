from __future__ import annotations

import pytest
from mcp import Client
from mcp.server.auth.provider import AccessToken

from ada_ledger.canonical_json import sha256_json
from ada_ledger.mcp_server import (
    ADAE_SCOPE_AUTHORIZE,
    ADAE_SCOPE_CONNECT,
    ADAE_SCOPE_EXECUTE,
    ADAE_SCOPE_REVOCATION_READ,
    McpActionRequest,
    McpAuthorizationDecision,
    McpPrincipal,
    McpRevocationRequest,
    McpRevocationStatus,
    create_adae_mcp_server,
)

RESOURCE = "https://adae.example.com/mcp"
ISSUER = "https://identity.example.com/"
CHAIN = [
    {
        "payload": {
            "version": "adae-delegation/1",
            "id": "delegation-1",
            "root_id": "root-1",
        },
        "signature": "not-verified-by-the-mcp-adapter",
    }
]


class FakeTokenVerifier:
    async def verify_token(self, token: str) -> AccessToken | None:
        if token != "valid-test-token":
            return None
        return access_token()


def access_token(*, scopes: list[str] | None = None, subject: str = "user:42") -> AccessToken:
    return AccessToken(
        token="opaque-test-token",
        client_id="agent-runtime",
        scopes=scopes or [ADAE_SCOPE_CONNECT, ADAE_SCOPE_AUTHORIZE, ADAE_SCOPE_REVOCATION_READ],
        resource=RESOURCE,
        subject=subject,
        claims={"sub": subject, "tenant_id": "tenant-123"},
    )


class FakeBackend:
    supports_argument_constraints = False

    def __init__(self) -> None:
        self.action_request: McpActionRequest | None = None
        self.revocation_request: McpRevocationRequest | None = None
        self.decision: McpAuthorizationDecision | None = None
        self.status: McpRevocationStatus | None = None
        self.calls = 0
        self.fail_authorize = False
        self.fail_revocation = False

    async def authorize_action(self, request: McpActionRequest) -> McpAuthorizationDecision:
        self.calls += 1
        self.action_request = request
        if self.fail_authorize:
            raise RuntimeError("private database exception must not escape")
        return self.decision or McpAuthorizationDecision(
            allowed=True,
            decision_id="decision-123",
            tenant_id=request.principal.tenant_id,
            subject=request.principal.subject,
            action=request.action,
            resource=request.resource,
            audience=request.audience,
            delegation_digest=request.delegation_digest,
            evidence_digest="a" * 64,
            policy_version="policy-v7",
            revocation_current_epoch=4,
            revocation_acknowledged_epoch=4,
            revocation_fresh=True,
            action_jti="action-jti-123",
            action_digest="b" * 64,
        )

    async def check_revocation(self, request: McpRevocationRequest) -> McpRevocationStatus:
        self.calls += 1
        self.revocation_request = request
        if self.fail_revocation:
            raise RuntimeError("private database exception must not escape")
        return self.status or McpRevocationStatus(
            tenant_id=request.principal.tenant_id,
            subject=request.principal.subject,
            delegation_digest=request.delegation_digest,
            state="clear",
            current_epoch=4,
            acknowledged_epoch=4,
            fresh=True,
            checked_at="2026-11-30T17:00:00Z",
        )


def make_server(backend: FakeBackend):
    return create_adae_mcp_server(
        backend=backend,
        token_verifier=FakeTokenVerifier(),
        issuer_url=ISSUER,
        resource_server_url=RESOURCE,
    )


async def call_tool(monkeypatch, server, token: AccessToken | None, name: str, arguments: dict):
    import ada_ledger.mcp_server as adapter

    monkeypatch.setattr(adapter, "get_access_token", lambda: token)
    async with Client(server) as client:
        result = await client.call_tool(name, arguments)
    assert result.structured_content is not None
    return result.structured_content


@pytest.mark.asyncio
async def test_server_registers_oauth_protected_adae_tools():
    backend = FakeBackend()
    server = make_server(backend)
    async with Client(server) as client:
        listed = await client.list_tools()
    names = {tool.name for tool in listed.tools}
    assert names == {"adae_authorize_action", "adae_check_revocation"}
    app = server.streamable_http_app()
    route_paths = {route.path for route in app.routes if hasattr(route, "path")}
    assert "/.well-known/oauth-protected-resource/mcp" in route_paths


@pytest.mark.asyncio
async def test_mcp_adapter_preserves_optional_argument_constraint_sidecar_chain(monkeypatch):
    backend = FakeBackend()
    backend.supports_argument_constraints = True
    sidecars = [{"payload": {"test_fixture": True}, "signature": "test-signature"}]
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_authorize_action",
        {
            "action": "payment:read",
            "resource": "account:123",
            "audience": "payments-api",
            "delegation_chain": CHAIN,
            "argument_constraints_chain": sidecars,
        },
    )

    assert result["allowed"] is True
    assert backend.action_request is not None
    assert backend.action_request.argument_constraints_chain == tuple(sidecars)




@pytest.mark.asyncio
async def test_mcp_adapter_fails_closed_when_backend_does_not_advertise_constraint_enforcement(monkeypatch):
    backend = FakeBackend()
    sidecars = [{"payload": {"test_fixture": True}, "signature": "test-signature"}]
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_authorize_action",
        {
            "action": "payment:read",
            "resource": "account:123",
            "audience": "payments-api",
            "delegation_chain": CHAIN,
            "argument_constraints_chain": sidecars,
        },
    )

    assert result["allowed"] is False
    assert result["decision"] == "indeterminate"
    assert backend.action_request is None
    assert backend.calls == 0


@pytest.mark.asyncio
async def test_mcp_adapter_rejects_sidecar_chain_length_mismatch_before_backend(monkeypatch):
    backend = FakeBackend()
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_authorize_action",
        {
            "action": "payment:read",
            "resource": "account:123",
            "audience": "payments-api",
            "delegation_chain": CHAIN,
            "argument_constraints_chain": [],
        },
    )

    assert result["allowed"] is False
    assert result["decision"] == "indeterminate"
    assert backend.action_request is None
    assert backend.calls == 0


@pytest.mark.asyncio
async def test_authorize_uses_verified_tenant_and_subject_not_tool_arguments(monkeypatch):
    backend = FakeBackend()
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_authorize_action",
        {"action": "payment:read", "resource": "account:123", "audience": "payments-api", "delegation_chain": CHAIN},
    )
    assert result["decision"] == "allowed"
    assert result["allowed"] is True
    assert backend.action_request is not None
    assert backend.action_request.principal == McpPrincipal(
        tenant_id="tenant-123",
        subject="user:42",
        client_id="agent-runtime",
        scopes=frozenset({ADAE_SCOPE_CONNECT, ADAE_SCOPE_AUTHORIZE, ADAE_SCOPE_REVOCATION_READ}),
    )
    assert backend.action_request.delegation_digest == result["delegation_digest"]


@pytest.mark.asyncio
async def test_missing_authenticated_identity_fails_closed_without_backend_call(monkeypatch):
    backend = FakeBackend()
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        None,
        "adae_authorize_action",
        {"action": "payment:read", "resource": "account:123", "audience": "payments-api", "delegation_chain": CHAIN},
    )
    assert result["allowed"] is False
    assert result["decision"] == "indeterminate"
    assert backend.calls == 0


@pytest.mark.asyncio
async def test_missing_action_scope_fails_closed_without_backend_call(monkeypatch):
    backend = FakeBackend()
    token = access_token(scopes=[ADAE_SCOPE_CONNECT, ADAE_SCOPE_REVOCATION_READ])
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        token,
        "adae_authorize_action",
        {"action": "payment:read", "resource": "account:123", "audience": "payments-api", "delegation_chain": CHAIN},
    )
    assert result["allowed"] is False
    assert result["reason"] == "missing_scope"
    assert backend.calls == 0


@pytest.mark.asyncio
async def test_token_subject_mismatch_fails_closed(monkeypatch):
    backend = FakeBackend()
    token = access_token(subject="user:42")
    token.claims["sub"] = "user:other"
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        token,
        "adae_authorize_action",
        {"action": "payment:read", "resource": "account:123", "audience": "payments-api", "delegation_chain": CHAIN},
    )
    assert result["allowed"] is False
    assert backend.calls == 0


@pytest.mark.asyncio
async def test_wrong_resource_token_fails_closed(monkeypatch):
    backend = FakeBackend()
    token = AccessToken(
        token="opaque-test-token",
        client_id="agent-runtime",
        scopes=[ADAE_SCOPE_CONNECT, ADAE_SCOPE_AUTHORIZE, ADAE_SCOPE_REVOCATION_READ],
        resource="https://other.example.com/mcp",
        subject="user:42",
        claims={"sub": "user:42", "tenant_id": "tenant-123"},
    )
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        token,
        "adae_authorize_action",
        {"action": "payment:read", "resource": "account:123", "audience": "payments-api", "delegation_chain": CHAIN},
    )
    assert result["allowed"] is False
    assert backend.calls == 0


@pytest.mark.asyncio
async def test_allowed_decision_with_stale_revocation_is_rejected(monkeypatch):
    backend = FakeBackend()
    backend.decision = McpAuthorizationDecision(
        allowed=True,
        decision_id="decision-stale",
        tenant_id="tenant-123",
        subject="user:42",
        action="payment:read",
        resource="account:123",
        audience="payments-api",
        delegation_digest=sha256_json(CHAIN),
        evidence_digest="a" * 64,
        policy_version="policy-v7",
        revocation_current_epoch=7,
        revocation_acknowledged_epoch=6,
        revocation_fresh=False,
    )
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_authorize_action",
        {"action": "payment:read", "resource": "account:123", "audience": "payments-api", "delegation_chain": CHAIN},
    )
    assert result["allowed"] is False
    assert result["decision"] == "indeterminate"


@pytest.mark.asyncio
async def test_stale_clear_revocation_status_is_reported_as_unknown(monkeypatch):
    backend = FakeBackend()
    backend.status = McpRevocationStatus(
        tenant_id="tenant-123",
        subject="user:42",
        delegation_digest=sha256_json(CHAIN),
        state="clear",
        current_epoch=8,
        acknowledged_epoch=7,
        fresh=False,
        checked_at="2026-11-30T17:00:00Z",
    )
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_check_revocation",
        {"delegation_chain": CHAIN},
    )
    assert result["state"] == "unknown"
    assert result["fail_closed"] is True


@pytest.mark.asyncio
async def test_revocation_check_requires_its_own_scope(monkeypatch):
    backend = FakeBackend()
    token = access_token(scopes=[ADAE_SCOPE_CONNECT, ADAE_SCOPE_AUTHORIZE])
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        token,
        "adae_check_revocation",
        {"delegation_chain": CHAIN},
    )
    assert result["state"] == "unknown"
    assert result["reason"] == "missing_scope"
    assert backend.calls == 0


def test_server_rejects_non_https_issuer_and_resource_urls():
    backend = FakeBackend()
    with pytest.raises(ValueError, match="HTTPS"):
        create_adae_mcp_server(
            backend=backend,
            token_verifier=FakeTokenVerifier(),
            issuer_url="http://identity.example.com/",
            resource_server_url=RESOURCE,
        )
    with pytest.raises(ValueError, match="HTTPS"):
        create_adae_mcp_server(
            backend=backend,
            token_verifier=FakeTokenVerifier(),
            issuer_url=ISSUER,
            resource_server_url="http://adae.example.com/mcp",
        )


def test_server_allows_explicit_localhost_development_only():
    server = create_adae_mcp_server(
        backend=FakeBackend(),
        token_verifier=FakeTokenVerifier(),
        issuer_url="http://localhost:9000/",
        resource_server_url="http://127.0.0.1:8000/mcp",
        allow_insecure_localhost=True,
    )
    assert server.name == "ADAE"

@pytest.mark.asyncio
async def test_streamable_http_publishes_resource_metadata_and_challenges_without_bearer():
    import httpx2

    app = make_server(FakeBackend()).streamable_http_app()
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="https://adae.example.com") as client:
        metadata = await client.get("/.well-known/oauth-protected-resource/mcp")
        assert metadata.status_code == 200
        assert metadata.json()["resource"] == RESOURCE
        assert metadata.json()["authorization_servers"] == [ISSUER]
        assert metadata.json()["scopes_supported"] == [
            ADAE_SCOPE_CONNECT,
            ADAE_SCOPE_AUTHORIZE,
            ADAE_SCOPE_REVOCATION_READ,
        ]

        response = await client.post("/mcp", json={})
        assert response.status_code == 401
        challenge = response.headers["www-authenticate"]
        assert "Bearer" in challenge
        assert "resource_metadata=" in challenge


@pytest.mark.asyncio
async def test_missing_tenant_claim_fails_closed(monkeypatch):
    backend = FakeBackend()
    token = access_token()
    token.claims.pop("tenant_id")
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        token,
        "adae_authorize_action",
        {"action": "payment:read", "resource": "account:123", "audience": "payments-api", "delegation_chain": CHAIN},
    )
    assert result["allowed"] is False
    assert backend.calls == 0


@pytest.mark.asyncio
async def test_authorization_backend_error_fails_closed_and_hides_exception(monkeypatch):
    backend = FakeBackend()
    backend.fail_authorize = True
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_authorize_action",
        {"action": "payment:read", "resource": "account:123", "audience": "payments-api", "delegation_chain": CHAIN},
    )
    assert result["decision"] == "indeterminate"
    assert result["allowed"] is False
    assert "private database exception" not in str(result)


@pytest.mark.asyncio
async def test_revocation_backend_error_returns_unknown_and_fails_closed(monkeypatch):
    backend = FakeBackend()
    backend.fail_revocation = True
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_check_revocation",
        {"delegation_chain": CHAIN},
    )
    assert result["state"] == "unknown"
    assert result["fresh"] is False
    assert result["fail_closed"] is True


@pytest.mark.asyncio
async def test_empty_chain_fails_closed_without_backend_call(monkeypatch):
    backend = FakeBackend()
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_authorize_action",
        {"action": "payment:read", "resource": "account:123", "audience": "payments-api", "delegation_chain": []},
    )
    assert result["decision"] == "indeterminate"
    assert result["allowed"] is False
    assert backend.calls == 0

@pytest.mark.asyncio
async def test_authenticated_streamable_http_call_reaches_adae_backend():
    import httpx2
    from mcp.client.streamable_http import streamable_http_client

    backend = FakeBackend()
    app = make_server(backend).streamable_http_app()
    http_client = httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),
        base_url="https://adae.example.com",
        headers={"Authorization": "Bearer valid-test-token"},
    )
    try:
        async with app.router.lifespan_context(app), Client(
            streamable_http_client(
                "https://adae.example.com/mcp", http_client=http_client
            )
        ) as client:
            tools = await client.list_tools()
            assert {tool.name for tool in tools.tools} == {
                "adae_authorize_action",
                "adae_check_revocation",
            }
            result = await client.call_tool(
                "adae_authorize_action",
                {
                    "action": "payment:read",
                    "resource": "account:123",
                    "audience": "payments-api",
                    "delegation_chain": CHAIN,
                },
            )
            assert result.structured_content["allowed"] is True
            assert backend.action_request is not None
            assert backend.action_request.principal.subject == "user:42"
    finally:
        await http_client.aclose()


class FakeExecutionGateway:
    def __init__(self) -> None:
        self.calls = []
        self.status = "succeeded"

    async def execute(self, *, principal, action_jti, action_digest):
        from types import SimpleNamespace

        self.calls.append((principal, action_jti, action_digest))
        return SimpleNamespace(
            status=self.status,
            action_jti=action_jti,
            action_digest=action_digest,
            attempt_id="attempt-123",
            idempotency_key=f"adae:{principal.tenant_id}:{action_jti}",
            result={"simulated": True},
            result_digest="b" * 64,
            event_digest="c" * 64,
        )


def make_server_with_execution(backend: FakeBackend, gateway: FakeExecutionGateway):
    return create_adae_mcp_server(
        backend=backend,
        token_verifier=FakeTokenVerifier(),
        issuer_url=ISSUER,
        resource_server_url=RESOURCE,
        execution_gateway=gateway,
    )


@pytest.mark.asyncio
async def test_execution_tool_is_registered_and_requires_dedicated_scope(monkeypatch):
    backend = FakeBackend()
    gateway = FakeExecutionGateway()
    server = make_server_with_execution(backend, gateway)
    async with Client(server) as client:
        tools = await client.list_tools()
    assert {tool.name for tool in tools.tools} == {
        "adae_authorize_action", "adae_check_revocation", "adae_execute_action"
    }

    token = access_token(scopes=[ADAE_SCOPE_CONNECT, ADAE_SCOPE_AUTHORIZE])
    denied = await call_tool(
        monkeypatch, server, token, "adae_execute_action",
        {"action_jti": "action-123", "action_digest": "a" * 64},
    )
    assert denied["decision"] == "denied"
    assert denied["reason"] == "missing_scope"
    assert gateway.calls == []


@pytest.mark.asyncio
async def test_execution_tool_binds_verified_oauth_identity_and_returns_durable_receipt(monkeypatch):
    backend = FakeBackend()
    gateway = FakeExecutionGateway()
    server = make_server_with_execution(backend, gateway)
    token = access_token(scopes=[ADAE_SCOPE_CONNECT, ADAE_SCOPE_EXECUTE], subject="agent:executor")

    result = await call_tool(
        monkeypatch, server, token, "adae_execute_action",
        {"action_jti": "action-123", "action_digest": "a" * 64},
    )

    assert result["decision"] == "executed"
    assert result["executed"] is True
    assert result["attempt_id"] == "attempt-123"
    assert result["result_digest"] == "b" * 64
    principal, action_jti, action_digest = gateway.calls[0]
    assert principal.tenant_id == "tenant-123"
    assert principal.subject == "agent:executor"
    assert principal.client_id == "agent-runtime"
    assert action_jti == "action-123"
    assert action_digest == "a" * 64


@pytest.mark.asyncio
async def test_execution_tool_resource_metadata_advertises_scope_only_when_enabled():
    backend = FakeBackend()
    gateway = FakeExecutionGateway()
    app = make_server_with_execution(backend, gateway).streamable_http_app()
    import httpx2

    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),
        base_url="https://adae.example.com",
    ) as client:
        metadata = await client.get("/.well-known/oauth-protected-resource/mcp")
    assert metadata.status_code == 200
    assert ADAE_SCOPE_EXECUTE in metadata.json()["scopes_supported"]


@pytest.mark.asyncio
async def test_authorize_rejects_secret_bearing_parameters_before_backend(monkeypatch):
    backend = FakeBackend()
    token = access_token(scopes=[ADAE_SCOPE_CONNECT, ADAE_SCOPE_AUTHORIZE])
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        token,
        "adae_authorize_action",
        {
            "action": "payment:create",
            "resource": "account:123",
            "audience": "payments-api",
            "delegation_chain": CHAIN,
            "parameters": {"metadata": {"api_key": "must-not-be-stored"}},
        },
    )
    assert result["allowed"] is False
    assert result["decision"] == "indeterminate"
    assert result["fail_closed"] is True
    assert backend.calls == 0


@pytest.mark.asyncio
async def test_authorize_forwards_bounded_liability_statements_to_backend(monkeypatch):
    backend = FakeBackend()
    statements = ["cose-sign1:" + "A" * 128, "cose-sign1:" + "B" * 128]
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_authorize_action",
        {
            "action": "payment:read",
            "resource": "account:123",
            "audience": "payments-api",
            "delegation_chain": CHAIN,
            "liability_statements": statements,
        },
    )
    assert result["decision"] == "allowed"
    assert backend.action_request is not None
    assert backend.action_request.liability_statements == tuple(statements)


@pytest.mark.asyncio
async def test_authorize_rejects_unbounded_liability_statement_list_before_backend(monkeypatch):
    backend = FakeBackend()
    result = await call_tool(
        monkeypatch,
        make_server(backend),
        access_token(),
        "adae_authorize_action",
        {
            "action": "payment:read",
            "resource": "account:123",
            "audience": "payments-api",
            "delegation_chain": CHAIN,
            "liability_statements": ["x" * 128] * 17,
        },
    )
    assert result["decision"] == "indeterminate"
    assert result["allowed"] is False
    assert backend.calls == 0
