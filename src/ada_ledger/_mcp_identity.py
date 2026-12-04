"""MCP identity types shared by the SDK integration and SDK-free callers."""
from __future__ import annotations

from dataclasses import dataclass

ADAE_SCOPE_EXECUTE = "adae:execute"


@dataclass(frozen=True, slots=True)
class McpPrincipal:
    """Identity derived only from an OAuth token verified by the host IdP adapter."""

    tenant_id: str
    subject: str
    client_id: str
    scopes: frozenset[str]
    cnf_x5t_s256: str | None = None
