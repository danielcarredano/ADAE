# ADAE delegation check before an OpenAI Agents SDK tool runs

This example shows ADAE checking a signed delegation chain before a function
tool in the [OpenAI Agents SDK](https://github.com/openai/openai-agents-python)
executes. It is an example only. ADAE is alpha software. It has had no
independent audit. This project is not affiliated with or endorsed by OpenAI.

Verified against `openai-agents==0.29.0`.

## What it shows

An agent has two function tools. `read_invoice` reads a sample invoice.
`pay_invoice` records a simulated payment. No real payment system is called.

The host builds a signed `adae-delegation/1` chain before the run.

1. `org:acme-finance` grants `agent:ap-orchestrator` read and pay on two
   invoices with a 1000.00 USD ceiling.
2. `agent:ap-orchestrator` grants `agent:invoice-assistant` the same actions
   with a 500.00 USD ceiling and at most 10 calls.

Each tool carries an ADAE tool input guardrail. The SDK runs it immediately
before the tool body. The guardrail does this for every call:

- maps the tool name to an ADAE action (`invoice:read` or `invoice:pay`)
- maps the invoice id to a resource (`invoice:INV-1001`)
- verifies every Ed25519 signature, parent link, scope narrowing, validity
  window and hop limit with `ada_ledger.delegation.verify_delegation_chain`
- checks that the agent is the terminal delegatee
- checks every hop digest against the revocation set
- checks the call ceiling and the cumulative spend ceiling and the currency
- reserves the call and amount, then signs an `adae-action-receipt/1` receipt

If any step fails, or the check itself raises, the guardrail returns
`reject_content`. The tool body does not run. The model receives a short
denial message instead of a tool result.

The scripted run produces these decisions.

| Call | Result |
| --- | --- |
| `read_invoice INV-1001` | allowed with a signed receipt |
| `pay_invoice INV-1001 120.00 USD` | allowed with a signed receipt |
| `pay_invoice INV-1002 900.00 USD` | denied `spend_ceiling_exceeded` |
| `pay_invoice INV-1001 1.00 EUR` | denied `currency_mismatch` |
| host revokes the root grant | |
| `pay_invoice INV-1001 10.00 USD` | denied `delegation_revoked` |
| `read_invoice INV-1002` | denied `delegation_revoked` |

The script then verifies both receipts offline with public keys only. The
offline check confirms the receipt signature, the action digest, the
delegation digests and that the chain authorized the action at the receipt
time.

## Hook choice

The example uses a tool input guardrail (`ToolInputGuardrail`, attached with
`@function_tool(tool_input_guardrails=[...])`). The SDK documents it as running
on every guarded function tool call before execution, with the ability to skip
the call. Agent level input guardrails run only on the first agent input, so
they cannot see each tool call. Human approval (`needs_approval`) pauses for a
person. It does not verify signed delegation. The two can be combined. When a
tool needs approval, the SDK runs tool input guardrails after approval and
right before execution.

## Run it

From the repository root with Python 3.11 or later:

```sh
python -m venv .venv
.venv/bin/pip install -e '.[test,openai-agents]'
.venv/bin/python examples/openai_agents_sdk/run.py
.venv/bin/pytest -q tests/test_openai_agents_sdk_example.py
```

The default mode needs no API key and makes no network calls. It drives the
real SDK `Runner` with the SDK's own `agents.testing.ScriptedModel`, so each
tool call passes through the real guardrail pipeline. It exits non zero if any
decision differs from the table above.

An optional live run uses a hosted model. Model requests can incur charges.
The model may choose different calls. The script checks only that the number
of simulated payments equals the number of allowed pay decisions.

```sh
OPENAI_API_KEY=... .venv/bin/python examples/openai_agents_sdk/run.py --live --model "$OPENAI_MODEL"
```

## Limits

- This is an example. It is not a supported integration.
- Keys are generated in process for each run. A real host loads the trusted
  root key and the receipt signing key from its own key management.
- Call counts, spend and revocations live in process memory. A real host needs
  a durable ledger and a signed revocation feed. The ADAE execution gateway
  and PostgreSQL ledger cover that path. See the
  [delegation walkthrough](../delegation_walkthrough/README.md).
- The guardrail does not check proof of possession of the agent's delegated
  key. The host binds the chain to the agent before the run.
- The receipt records an authorization before the tool runs. It does not prove
  the tool succeeded. A failed tool still consumes its reserved budget.
- Receipts are not appended to a transparency log here. An offline verifier
  cannot learn the revocation state at receipt time from the receipt alone.
- Hosted tools and built in execution tools in the SDK do not use the tool
  guardrail pipeline. Only function tools are covered.
- Tool arguments come from the model. The guardrail checks them against the
  delegated scope. It cannot judge whether a payment is a good idea.
