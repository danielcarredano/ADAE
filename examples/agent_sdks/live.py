"""Opt-in model calls. Only the synthetic payment adapter is exposed."""
import argparse
import asyncio

from adapters import NAME, claude_server, openai_tool
from agents import Agent, Runner, set_tracing_disabled
from check import bind
from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, query

from ada_ledger.demo import EnterpriseDemo

PROMPT = f"Call the {NAME} tool once with no arguments. Report the returned status."


async def run(provider, model):
    demo = EnterpriseDemo()
    action = bind(demo, demo.payment_jti)
    if provider == "openai":
        set_tracing_disabled(True)
        agent = Agent(name="ADAE test", model=model, tools=[openai_tool(action)])
        await Runner.run(agent, PROMPT, max_turns=3)
    else:
        options = ClaudeAgentOptions(
            model=model,
            tools=[],
            mcp_servers={"adae": claude_server(action)},
            allowed_tools=[f"mcp__adae__{NAME}"],
            strict_mcp_config=True,
            setting_sources=[],
            max_turns=3,
        )
        async for message in query(prompt=PROMPT, options=options):
            if isinstance(message, ResultMessage) and message.is_error:
                raise RuntimeError("Claude returned an error")
    if demo.ledger.payment_executor.operation_count != 1:
        raise RuntimeError("Expected one simulated payment. Check tool access and model behavior.")
    print(provider, "one simulated payment observed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provider", choices=["openai", "claude"])
    parser.add_argument("--model", required=True)
    args = parser.parse_args()
    asyncio.run(run(args.provider, args.model))
