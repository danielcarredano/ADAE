"""Keep the README "Protect an MCP server" quickstart importable and wired to the real API."""
from __future__ import annotations

import importlib.util
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mcp import Client

from ada_ledger.interop import SpiffeId, VerifiedSpiffeJwtSvid

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/protect_mcp_server/server.py"
AUDIENCE = "adae://execution-gateway"


def _load_example():
    spec = importlib.util.spec_from_file_location("adae_protect_mcp_example", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _ContractOnlyLedger:
    """Implements the method names the backend and gateway check; never called here."""

    async def get_principal_policy(self, *args, **kwargs): raise AssertionError("not called")
    async def resolve_delegation_root_keys(self, *args, **kwargs): raise AssertionError("not called")
    async def get_effective_revoked_subjects(self, *args, **kwargs): raise AssertionError("not called")
    async def get_revocation_freshness(self, *args, **kwargs): raise AssertionError("not called")
    async def get_active_revocation_consumer_keys(self, *args, **kwargs): raise AssertionError("not called")
    async def consume_authorized_action(self, *args, **kwargs): raise AssertionError("not called")
    async def claim_action_execution(self, *args, **kwargs): raise AssertionError("not called")
    async def complete_action_execution(self, *args, **kwargs): raise AssertionError("not called")


class _RejectAllTokens:
    async def verify_token(self, token: str):
        return None


def _test_svid() -> VerifiedSpiffeJwtSvid:
    return VerifiedSpiffeJwtSvid(
        spiffe_id=SpiffeId("example.test", "/workload/tickets-gateway"),
        audience=(AUDIENCE,),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        key_id="test-only-not-a-real-identity",
        algorithm="EdDSA",
        jwt_id=str(uuid.uuid4()),
        claims={"test_only": True},
    )


@pytest.mark.asyncio
async def test_quickstart_builds_an_oauth_protected_server_with_the_execute_tool():
    example = _load_example()
    server = example.build_protected_server(
        ledger=_ContractOnlyLedger(),
        executor_svid=_test_svid(),
        executor_svid_audience=AUDIENCE,
        token_verifier=_RejectAllTokens(),
        issuer_url="https://identity.example.com/",
        resource_server_url="https://tickets.example.com/mcp",
    )
    async with Client(server) as client:
        listed = await client.list_tools()
    assert {tool.name for tool in listed.tools} == {
        "adae_authorize_action",
        "adae_check_revocation",
        "adae_execute_action",
    }


@pytest.mark.asyncio
async def test_quickstart_tool_is_a_valid_execution_adapter():
    tool = _load_example().CreateTicketTool()
    result = await tool.execute(
        resource="queue/support", parameters={"title": "Printer"},
        amount_minor=0, currency=None, idempotency_key="0123456789abcdef",
    )
    assert result == {"ticket": "queue/support#01234567", "title": "Printer"}
    assert tool.action_name == "tickets.create" and "adae://tickets" in tool.audiences


def test_quickstart_stays_short():
    assert len(EXAMPLE.read_text(encoding="utf-8").splitlines()) <= 60
