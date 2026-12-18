"""Exercise real SDK tool handlers with the local ADAE demo ledger."""
import asyncio
import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock

from agents import Agent
from agents.tool_context import ToolContext
from claude_agent_sdk import ClaudeAgentOptions
from mcp import ClientSession
from mcp.shared.memory import create_client_server_memory_streams

from ada_ledger.demo import EnterpriseDemo
from adapters import NAME, ApprovedAction, claude_server, openai_tool


def bind(demo, jti):
    receipt = demo.ledger.receipts[jti]["receipt_context"]
    return ApprovedAction(demo.gateway, demo.principal, jti, receipt["action_digest"])


async def invoke_openai(action, arguments):
    agent = Agent(name="Receipt test", tools=[openai_tool(action)])
    tool = agent.tools[0]
    raw = json.dumps(arguments)
    ctx = ToolContext(context=None, tool_name=NAME, tool_call_id="test", tool_arguments=raw)
    return await tool.on_invoke_tool(ctx, raw)


async def invoke_claude(action, arguments):
    options = ClaudeAgentOptions(
        tools=[], mcp_servers={"adae": claude_server(action)},
        allowed_tools=[f"mcp__adae__{NAME}"],
    )
    server = options.mcp_servers["adae"]["instance"]
    async with create_client_server_memory_streams() as (client_io, server_io):
        async with asyncio.TaskGroup() as group:
            task = group.create_task(server.run(*server_io, server.create_initialization_options()))
            try:
                async with ClientSession(*client_io) as client:
                    await client.initialize()
                    assert [t.name for t in (await client.list_tools()).tools] == [NAME]
                    result = await client.call_tool(NAME, arguments)
                    text = result.content[0].text
                    assert result.is_error == (text != "succeeded")
                    if arguments and "validation" in text.lower():
                        return "invalid_arguments"
                    return text
            finally:
                task.cancel()


async def check(invoke):
    demo = EnterpriseDemo()
    action = bind(demo, demo.payment_jti)
    pending = bind(demo, demo.after_revoke_jti)
    executor = demo.ledger.payment_executor
    for status, expected in [
        ("failed", "failed_reconcile"),
        ("indeterminate", "indeterminate_reconcile"),
        ("unexpected", "unknown_reconcile"),
    ]:
        gateway = AsyncMock()
        gateway.execute.return_value = SimpleNamespace(status=status)
        assert await invoke(replace(action, gateway=gateway), {}) == expected
    gateway = AsyncMock()
    gateway.execute.side_effect = TimeoutError()
    assert await invoke(replace(action, gateway=gateway), {}) == "unknown_reconcile"
    assert await invoke(action, {"amount": 1}) == "invalid_arguments"
    assert await invoke(replace(action, action_digest="0" * 64), {}) == "denied"
    assert executor.operation_count == 0
    assert await invoke(action, {}) == "succeeded"
    assert await invoke(action, {}) == "replay_denied"
    demo.ledger.revoke()
    assert await invoke(pending, {}) == "denied"
    assert executor.operation_count == 1
    assert set(demo.ledger.attempts) == {demo.payment_jti}
    print(invoke.__name__, "PASS: outcome mapping, arguments, digest, success, replay, revocation; one simulated payment")


async def main():
    for invoke in (invoke_openai, invoke_claude):
        await check(invoke)
    demo = EnterpriseDemo()
    action = bind(demo, demo.payment_jti)
    assert await invoke_openai(action, {}) == "succeeded"
    assert await invoke_claude(action, {}) == "replay_denied"
    assert demo.ledger.payment_executor.operation_count == 1
    denied = bind(demo, demo.after_revoke_jti)
    demo.ledger.revoke()
    assert await invoke_claude(denied, {}) == "denied"
    assert await invoke_openai(denied, {}) == "denied"
    assert demo.ledger.payment_executor.operation_count == 1
    print("Cross-SDK replay and post-revocation requests denied")

    shared = EnterpriseDemo()
    action = bind(shared, shared.payment_jti)
    statuses = await asyncio.gather(invoke_openai(action, {}), invoke_claude(action, {}))
    assert sorted(statuses) == ["replay_denied", "succeeded"]
    assert shared.ledger.payment_executor.operation_count == 1
    print("Shared receipt: one success and one replay denial")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O so checks are enabled.")
    asyncio.run(main())
