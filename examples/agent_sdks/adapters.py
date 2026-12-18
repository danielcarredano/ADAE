"""One host-bound ADAE receipt per agent run. No model-supplied credentials."""

import json
from dataclasses import dataclass
from typing import Any

from ada_ledger.execution import ExecutionDenied, ExecutionGateway
from ada_ledger.mcp_server import McpPrincipal
from ada_ledger.postgres import LedgerRejected, ReplayDetected

NAME = "execute_approved_action"
DESCRIPTION = "Execute the single action preauthorized by the host. Do not retry."
SCHEMA = {"type": "object", "properties": {}, "additionalProperties": False}


@dataclass(frozen=True)
class ApprovedAction:
    gateway: ExecutionGateway
    principal: McpPrincipal
    action_jti: str
    action_digest: str

    async def dispatch(self, arguments: Any) -> str:
        if arguments != {}:
            return "invalid_arguments"
        try:
            result = await self.gateway.execute(
                principal=self.principal,
                action_jti=self.action_jti,
                action_digest=self.action_digest,
            )
        except ReplayDetected:
            return "replay_denied"
        except (ExecutionDenied, LedgerRejected):
            return "denied"
        except Exception:  # noqa: BLE001
            # An external effect may already have occurred. Reconcile before retry.
            return "unknown_reconcile"
        return {
            "succeeded": "succeeded",
            "failed": "failed_reconcile",
            "indeterminate": "indeterminate_reconcile",
        }.get(result.status, "unknown_reconcile")


def openai_tool(action: ApprovedAction):
    from agents import FunctionTool

    async def invoke(context, raw: str) -> str:
        try:
            arguments = json.loads(raw)
        except (TypeError, ValueError):
            return "invalid_arguments"
        return await action.dispatch(arguments)

    return FunctionTool(
        name=NAME,
        description=DESCRIPTION,
        params_json_schema=SCHEMA,
        on_invoke_tool=invoke,
        strict_json_schema=True,
    )


def claude_server(action: ApprovedAction):
    from claude_agent_sdk import create_sdk_mcp_server, tool

    @tool(NAME, DESCRIPTION, SCHEMA)
    async def execute(arguments: dict[str, Any]) -> dict[str, Any]:
        status = await action.dispatch(arguments)
        return {
            "content": [{"type": "text", "text": status}],
            "is_error": status != "succeeded",
        }

    return create_sdk_mcp_server(name="adae", tools=[execute])
