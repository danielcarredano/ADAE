"""ContextForge ``tool_pre_invoke`` plugin that gates MCP tool calls on ADAE delegation evidence.

Test environments only. ADAE is alpha and has no independent audit.

The plugin reads the ADAE evidence headers. It reads them from the
``extensions.http`` slot when the plugin holds the ``read_headers`` capability.
It falls back to the deprecated ``payload.headers`` field. It then calls
``adae_tool_gate.check_tool_call``. An allow returns ``continue_processing=True``.
Every deny returns ``continue_processing=False`` with a ``PluginViolation`` that
carries a stable ``ADAE_*`` code. Any exception inside the check is also a deny.

Tested against cpex 0.1.4. See README.md.

Demo: ``python adae_contextforge_plugin.py --demo``
"""
from __future__ import annotations

import argparse
import asyncio
import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from adae_tool_gate import (
    INTERNAL_ERROR,
    REASONS,
    Decision,
    GateConfig,
    ReplayGuard,
    check_tool_call,
)
from cpex.framework import (
    Plugin,
    PluginConfig,
    PluginContext,
    PluginViolation,
    ToolPreInvokePayload,
    ToolPreInvokeResult,
)
from cpex.framework.extensions.extensions import Extensions

VIOLATION_HTTP_STATUS = 403


def _headers_from(payload: ToolPreInvokePayload, extensions: Extensions | None) -> Mapping[str, Any]:
    http = getattr(extensions, "http", None) if extensions is not None else None
    if http is not None and getattr(http, "headers", None):
        return dict(http.headers)
    if payload.headers is not None:
        return dict(payload.headers.root)
    return {}


class AdaeDelegationPlugin(Plugin):
    """Blocks a tool call unless ADAE delegation evidence authorizes it.

    The trust inputs come from the plugin ``config`` block. They are the trusted
    root keys and the root issuer and the audience and the resource and the
    tenant. The request never supplies them.
    """

    def __init__(self, config: PluginConfig, *, clock: Any = None, replay_guard: ReplayGuard | None = None) -> None:
        super().__init__(config)
        # A bad config raises here. The plugin then fails to load and the gateway fails closed.
        self._gate = GateConfig.from_mapping(config.config or {})
        self._clock = clock
        self._replay_guard = replay_guard or ReplayGuard()

    def _now(self) -> datetime | None:
        return self._clock() if self._clock is not None else None

    @staticmethod
    def _blocked(decision: Decision, tool: str) -> ToolPreInvokeResult:
        reason = decision.reason or REASONS[INTERNAL_ERROR]
        return ToolPreInvokeResult(
            continue_processing=False,
            violation=PluginViolation(
                reason=reason,
                description=f"ADAE denied tool {tool!r}: {decision.detail or reason}",
                code=decision.code or INTERNAL_ERROR,
                details={"tool": tool, "adae_code": decision.code or INTERNAL_ERROR},
                http_status_code=VIOLATION_HTTP_STATUS,
            ),
        )

    async def tool_pre_invoke(self, payload: ToolPreInvokePayload, context: PluginContext,
                              extensions: Extensions | None = None) -> ToolPreInvokeResult:
        tool = payload.name
        try:
            decision = check_tool_call(tool=tool, arguments=payload.args, headers=_headers_from(payload, extensions),
                                       config=self._gate, replay_guard=self._replay_guard, now=self._now())
        except Exception as exc:  # noqa: BLE001  fail closed on any unexpected error
            decision = Decision(allowed=False, code=INTERNAL_ERROR, detail=type(exc).__name__)
        if not decision.allowed:
            return self._blocked(decision, tool)
        context.state["adae"] = dict(decision.claims)
        return ToolPreInvokeResult(continue_processing=True, metadata={"adae": dict(decision.claims)})


def _demo() -> None:
    """Build an ephemeral chain and run four tool calls through the plugin."""
    from datetime import UTC

    from adae_tool_gate import build_evidence_headers, tool_call_action
    from cpex.framework import GlobalContext
    from cpex.framework.extensions.http import HttpExtension
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ada_ledger.argument_constraints import (
        argument_constraints_digest,
        sign_argument_constraints,
    )
    from ada_ledger.binding import create_delegatee_proof
    from ada_ledger.delegation import delegation_digest, sign_delegation
    from ada_ledger.signing import LocalEd25519Signer

    now = datetime.now(UTC)
    audience, resource, tenant = "adae://contextforge-demo", "mcp://github", "tenant-demo"
    root, agent_a, agent_b = (Ed25519PrivateKey.generate() for _ in range(3))
    jwk = {kid: LocalEd25519Signer(kid, key).public_jwk()
           for kid, key in (("root-key", root), ("agent-a-key", agent_a), ("agent-b-key", agent_b))}
    base = {"version": "adae-delegation/1", "root_id": "demo-root", "audience": [audience],
            "resources": [resource], "not_before": int(now.timestamp()) - 60,
            "expires_at": int(now.timestamp()) + 900, "max_hops": 2, "max_calls": 10,
            "max_spend_minor": 0, "currency": "USD"}
    hop0 = sign_delegation({**base, "id": "d0", "parent_digest": None, "hop": 0, "issuer": "org:example",
                            "issuer_key_id": "root-key", "delegatee": "agent:a",
                            "delegatee_signing_key": jwk["agent-a-key"],
                            "actions": ["mcp.tools.call:create_issue", "mcp.tools.call:list_issues"]}, root)
    hop1 = sign_delegation({**base, "id": "d1", "parent_digest": delegation_digest(hop0), "hop": 1,
                            "issuer": "agent:a", "issuer_key_id": "agent-a-key", "delegatee": "agent:b",
                            "delegatee_signing_key": jwk["agent-b-key"],
                            "actions": ["mcp.tools.call:create_issue"]}, agent_a)
    chain = [hop0, hop1]
    title = {"title": {"constraint_type": "one_of", "values": ["demo"]}}
    side0 = sign_argument_constraints({
        "version": "adae-argument-constraints/1", "delegation_id": "d0",
        "delegation_digest": delegation_digest(hop0), "parent_digest": None, "hop": 0,
        "issuer": "org:example", "issuer_key_id": "root-key",
        "tools": {"mcp.tools.call:create_issue": title}}, root)
    side1 = sign_argument_constraints({
        "version": "adae-argument-constraints/1", "delegation_id": "d1",
        "delegation_digest": delegation_digest(hop1), "parent_digest": argument_constraints_digest(side0),
        "hop": 1, "issuer": "agent:a", "issuer_key_id": "agent-a-key",
        "tools": {"mcp.tools.call:create_issue": title}}, agent_a)
    signer = LocalEd25519Signer("agent-b-key", agent_b)

    def headers(tool: str, args: dict[str, Any]) -> dict[str, str]:
        proof = create_delegatee_proof(
            signer=signer, audience=audience, tenant_id=tenant,
            action=tool_call_action(tool, args, audience=audience, resource=resource),
            chain_digests=[delegation_digest(env) for env in chain], now=now)
        return build_evidence_headers(chain, proof, [side0, side1])

    plugin = AdaeDelegationPlugin(PluginConfig(
        name="adae_delegation", kind="adae_contextforge_plugin.AdaeDelegationPlugin",
        hooks=["tool_pre_invoke"], mode="enforce", config={
            "trusted_root_keys": {"root-key": jwk["root-key"]}, "root_issuer": "org:example",
            "audience": audience, "resource": resource, "tenant_id": tenant}))
    cases = [
        ("in scope", "create_issue", {"title": "demo"}, headers("create_issue", {"title": "demo"})),
        ("argument out of scope", "create_issue", {"title": "other"}, headers("create_issue", {"title": "other"})),
        ("tool out of scope", "list_issues", {}, headers("list_issues", {})),
        ("missing attestation", "create_issue", {"title": "demo"}, {}),
    ]
    for label, tool, args, hdrs in cases:
        payload = ToolPreInvokePayload(name=tool, args=args)
        context = PluginContext(global_context=GlobalContext(request_id=f"demo-{label}"))
        result = asyncio.run(plugin.tool_pre_invoke(payload, context, Extensions(http=HttpExtension(headers=hdrs))))
        violation = result.violation
        print(json.dumps({"case": label, "tool": tool, "continue_processing": result.continue_processing,
                          "code": violation.code if violation else None}))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--demo", action="store_true", help="run four tool calls through the plugin")
    args = parser.parse_args()
    if not args.demo:
        parser.error("use --demo")
    _demo()


if __name__ == "__main__":
    main()
