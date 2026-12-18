# ADAE tools for the OpenAI Agents SDK and Claude Agent SDK

Expose a single approved action as an OpenAI function tool or a Claude in-process
MCP tool. The host binds the receipt ID, digest, verified principal and execution
gateway before registering the tool. The model supplies an empty object. Both
paths call the same ADAE execution gateway.

## Reproduce locally

From the repository root, with Python 3.12 and uv:

```sh
uv venv --python 3.12
uv pip install -e '.[mcp]' -r examples/agent_sdks/requirements.txt
.venv/bin/python examples/agent_sdks/check.py
```

The check uses the real SDK packages and ADAE gateway. It invokes the OpenAI
function handler directly and calls the Claude SDK server through an in-memory
MCP client. No API keys, model calls or external payments are required.

Each SDK rejects extra arguments and a mismatched digest. The first valid
receipt succeeds. Replay is denied. A second receipt issued before revocation
is denied at execution after revocation. The simulated payment count stays at
one. The last checks reuse a receipt across providers and schedule both SDKs
against a fresh shared receipt. Expect one success and one replay denial.

The fixture uses EnterpriseDemo's synthetic identity, prepared receipts and
in-memory ledger. This checks dispatch behavior only. For separate SPIRE and
PostgreSQL coverage see the [delegation walkthrough](../delegation_walkthrough/README.md).

## Optional live model smoke test

Model requests can incur charges. Configure the respective SDK credentials
locally, choose a model available to the account and run one provider at a time.
Use a clean local environment with no workspace hooks or additional permissions.

```sh
.venv/bin/python examples/agent_sdks/live.py openai --model "$OPENAI_MODEL"
.venv/bin/python examples/agent_sdks/live.py claude --model "$CLAUDE_MODEL"
```

The live script checks the simulated adapter's effect count. The model may
decline a request. A failure to observe a payment fails the check.

## Integrating with a host

Create an ApprovedAction from a trusted authorization result for each run.
Pass openai_tool(action) to Agent.tools or claude_server(action) under the
adae key in ClaudeAgentOptions.mcp_servers. See live.py for the wiring.
Keep each tool instance scoped to a single principal and approved operation.
Treat exposing the tool as granting the agent the ability to trigger that
operation. Obtain required human approval first. Never expose an unguarded
alternative adapter or let a model select credentials or receipt references.

For a real host, supply a configured ExecutionGateway with durable ledger and
verified workload identity. Enforce the deployment's transport binding requirements
at the host boundary. This example covers local execution only. A successful
claim can precede a later revocation. Reconcile uncertain results against the
downstream system before any retry. Tool status text is informational. Use
the ledger and downstream records for evidence.
