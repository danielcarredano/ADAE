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
The Claude path sets `setting_sources=[]`, so the SDK does not load user,
project or local settings files, hooks or CLAUDE.md.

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
If you copy the Claude wiring, keep `setting_sources=[]`. Without it the SDK
loads settings from the user's home directory and the working directory.
Project settings can run hooks, which are shell commands, next to a tool
that can trigger a payment.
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

## Reproduce the PostgreSQL and SPIRE checks

From the repository root on Linux x86-64 with Docker Engine, Bash, Make,
curl and sha256sum, run `make delegation-walkthrough`. The existing CI
delegation-walkthrough job runs this same command. Setup downloads the
pinned dependencies. Runtime containers have no external network access.
The harness creates disposable test identities and simulated effects.
It neither needs API keys nor calls a hosted model.

The first stage checks the real SDK handlers with the demo ledger. The
second stage obtains local SPIRE identities, accepts signed requests over
mutual TLS and executes protected payments on PostgreSQL 17. The host
constructs the SDK principal from the fixed lab identity. Each SDK executes
one receipt. The other SDK must reject replay of that receipt. Both must
deny a separate pending receipt after ancestor revocation. Payment counts
are asserted in the running test. A separate MCP transport test checks
OAuth and certificate binding. The SDK calls themselves are in process.

The command replaces build/delegation-walkthrough. Preserve that directory
before rerunning. To recheck the exported SDK records from an installed
ADAE environment without the database or model access, run

```sh
out=build/delegation-walkthrough
python examples/delegation_walkthrough/verify_sdk.py "$out" --policy "$out/delegation-policy.json"
```

The verifier checks two distinct signed receipts against the supplied test
trust policy, chain, action scope and execution event consistency. It rejects
a swapped receipt. Provider labels, counts and denial observations are lab
reports, not signed provider statements. The generated test policy is for
reproduction only. Independent assurance requires separately trusted keys.
New runs generate fresh keys, timestamps and IDs. Compare the outcomes.

## Status handling

Only `succeeded` confirms success. Treat `denied`, `invalid_arguments` and
`replay_denied` as refusals. A replay denial says nothing about the first
call's outcome. `failed_reconcile` records a known failure.
`indeterminate_reconcile` indicates a possible effect and
`unknown_reconcile` indicates no reliable terminal answer. Do not retry
automatically. Use the host receipt and downstream records to reconcile.

## Refreshing the Docker SDK lock

The lab installs proof/requirements.txt first. The supplementary lock
contains only SDK dependencies outside that base. Regenerate from the
repository root with uv and review both locks together.

```bash
uv pip compile --python-version 3.11 --generate-hashes --no-header --no-annotate \
  --no-emit-package pip $(sed -n 's/^\([^ ]*\)==.*/--no-emit-package \1/p' proof/requirements.txt) \
  --constraint proof/requirements.txt examples/agent_sdks/requirements.txt \
  -o examples/agent_sdks/walkthrough.lock
```
