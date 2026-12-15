"""Protect an MCP tool with ADAE: authorize first, then execute through the gateway.

Agents call `adae_authorize_action` with their signed delegation chain. ADAE
verifies the chain, checks revocation and commits nonce/spend in PostgreSQL,
then returns a receipt. The tool itself runs only through `adae_execute_action`,
which re-reads that receipt, rechecks revocation and claims it once.
Requires: pip install 'agent-delegation-attestation-ledger[mcp]'
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ada_ledger.enterprise_authorization import PostgresMcpAuthorizationBackend
from ada_ledger.execution import ExecutionGateway
from ada_ledger.mcp_server import create_adae_mcp_server


class CreateTicketTool:
    """Your existing tool, wrapped as an ADAE execution adapter."""

    action_name = "tickets.create"  # must match the action in the signed delegation
    audiences = frozenset({"adae://tickets"})  # and its audience

    async def execute(
        self, *, resource: str, parameters: Mapping[str, Any],
        amount_minor: int, currency: str | None, idempotency_key: str,
    ) -> Mapping[str, Any]:
        # Call your real system here. Reuse idempotency_key so a retry never acts twice.
        return {"ticket": f"{resource}#{idempotency_key[:8]}", "title": parameters.get("title")}


def build_protected_server(
    *, ledger: Any, executor_svid: Any, executor_svid_audience: str,
    token_verifier: Any, issuer_url: str, resource_server_url: str,
):
    """Wire your tool behind ADAE. The host supplies every trust input.

    ledger: an opened `ada_ledger.postgres.PostgresLedger` on a migrated schema.
    executor_svid: this service's SPIFFE JWT-SVID, verified by the host.
    token_verifier: your IdP's MCP `TokenVerifier` (verified `sub` and `tenant_id`).
    """
    common = {"ledger": ledger, "executor_svid": executor_svid,
              "executor_svid_audience": executor_svid_audience}
    backend = PostgresMcpAuthorizationBackend(**common)
    gateway = ExecutionGateway(**common, adapters=[CreateTicketTool()])
    return create_adae_mcp_server(
        backend=backend, token_verifier=token_verifier, issuer_url=issuer_url,
        resource_server_url=resource_server_url, execution_gateway=gateway,
    )

# Serve only behind HTTPS, for example:
#   server = build_protected_server(...)
#   server.run(transport="streamable-http", host="0.0.0.0", port=8000)
# For a fully configured host (OIDC, SPIRE, receipts), see
# ada_ledger.host_runtime.create_production_runtime(adapters=[CreateTicketTool()], ...).
