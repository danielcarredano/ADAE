"""ADAE checks a signed delegation chain before an OpenAI Agents SDK tool runs.

Test mode (default) needs no API key. It drives the real Agents SDK Runner with
the SDK's ScriptedModel, so every tool call goes through the real tool input
guardrail pipeline. Live mode (--live) uses OPENAI_API_KEY and a hosted model.

    python examples/openai_agents_sdk/run.py
    OPENAI_API_KEY=... python examples/openai_agents_sdk/run.py --live --model "$OPENAI_MODEL"
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import os
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.signing import LocalEd25519Signer

sys.path.insert(0, str(Path(__file__).resolve().parent))
from adae_tool_gate import AdaeToolGate, ToolPolicy, verify_receipt_offline

ROOT_ISSUER = "org:acme-finance"
ORCHESTRATOR = "agent:ap-orchestrator"
AGENT_ID = "agent:invoice-assistant"
AUDIENCE = "invoices-api"
TENANT = "tenant:acme"
INVOICES = {
    "INV-1001": {"vendor": "Northwind Paper", "amount_minor": 12000, "currency": "USD"},
    "INV-1002": {"vendor": "Contoso Freight", "amount_minor": 90000, "currency": "USD"},
}


def _jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}


def build_chain(now: datetime):
    """Root grants the orchestrator 1000.00 USD. It grants the assistant 500.00 USD."""
    root_key, orch_key, agent_key = (Ed25519PrivateKey.generate() for _ in range(3))
    nbf, exp = int(now.timestamp()) - 60, int(now.timestamp()) + 3600

    def hop(index, issuer, issuer_kid, delegatee, child_key, child_kid, parent, calls, spend):
        return {
            "version": "adae-delegation/1", "id": f"del-{index}", "root_id": "grant-ap-2026",
            "parent_digest": parent, "hop": index, "issuer": issuer, "issuer_key_id": issuer_kid,
            "delegatee": delegatee, "audience": [AUDIENCE],
            "actions": ["invoice:read", "invoice:pay"],
            "resources": [f"invoice:{i}" for i in INVOICES],
            "not_before": nbf, "expires_at": exp, "max_hops": 2, "max_calls": calls,
            "max_spend_minor": spend, "currency": "USD",
            "delegatee_signing_key": _jwk(child_key, child_kid),
        }

    root = sign_delegation(hop(0, ROOT_ISSUER, "root-key", ORCHESTRATOR, orch_key, "orch-key",
                               None, 20, 100000), root_key)
    child = sign_delegation(hop(1, ORCHESTRATOR, "orch-key", AGENT_ID, agent_key, "agent-key",
                                delegation_digest(root), 10, 50000), orch_key)
    return [root, child], {"root-key": _jwk(root_key, "root-key")}


@dataclass
class Demo:
    gate: AdaeToolGate
    agent: Any
    trusted_root_keys: dict[str, dict[str, str]]
    receipt_signer: LocalEd25519Signer
    payments: list[dict[str, Any]] = field(default_factory=list)
    reads: list[str] = field(default_factory=list)


def build_demo(model: Any = None, now: datetime | None = None) -> Demo:
    from agents import Agent, function_tool

    now = now or datetime.now(UTC)
    chain, roots = build_chain(now)
    signer = LocalEd25519Signer.generate("adae-receipt-key")
    gate = AdaeToolGate(
        chain=chain, trusted_root_keys=roots, root_issuer=ROOT_ISSUER, audience=AUDIENCE,
        agent_id=AGENT_ID, tenant_id=TENANT, receipt_signer=signer,
        tools={"read_invoice": ToolPolicy("invoice:read"),
               "pay_invoice": ToolPolicy("invoice:pay", spends=True)},
    )
    demo = Demo(gate=gate, agent=None, trusted_root_keys=roots, receipt_signer=signer)
    guard = [gate.guardrail()]

    @function_tool(tool_input_guardrails=guard)
    def read_invoice(invoice_id: str) -> str:
        """Read one invoice by id, for example INV-1001."""
        demo.reads.append(invoice_id)
        invoice = INVOICES.get(invoice_id)
        return f"{invoice_id}: {invoice}" if invoice else f"{invoice_id}: not found"

    @function_tool(tool_input_guardrails=guard)
    def pay_invoice(invoice_id: str, amount_minor: int, currency: str) -> str:
        """Pay an invoice. amount_minor is in cents. This is a local simulation."""
        demo.payments.append({"invoice_id": invoice_id, "amount_minor": amount_minor, "currency": currency})
        return f"simulated payment of {amount_minor} {currency} for {invoice_id}"

    kwargs = {"model": model} if model is not None else {}
    demo.agent = Agent(
        name="Invoice assistant",
        instructions="Use the tools to read and pay invoices. Report any denial plainly.",
        tools=[read_invoice, pay_invoice],
        **kwargs,
    )
    return demo


def _step(name: str, args: dict[str, Any], call_id: str):
    from agents.testing import function_call
    return [function_call(name, args, call_id=call_id)]


async def run_test_mode(verbose: bool = True) -> dict[str, Any]:
    """Deterministic run with the SDK ScriptedModel. Returns a summary."""
    from agents import RunConfig, Runner
    from agents.testing import ScriptedModel, assistant_message

    config = RunConfig(tracing_disabled=True)
    model = ScriptedModel([
        _step("read_invoice", {"invoice_id": "INV-1001"}, "c1"),
        _step("pay_invoice", {"invoice_id": "INV-1001", "amount_minor": 12000, "currency": "USD"}, "c2"),
        _step("pay_invoice", {"invoice_id": "INV-1002", "amount_minor": 90000, "currency": "USD"}, "c3"),
        _step("pay_invoice", {"invoice_id": "INV-1001", "amount_minor": 100, "currency": "EUR"}, "c4"),
        [assistant_message("Paid INV-1001. INV-1002 was denied.")],
    ])
    demo = build_demo(model=model)
    await Runner.run(demo.agent, "Read INV-1001, pay it, then pay INV-1002.", run_config=config)

    # The host revokes the root grant. The assistant's own hop is unchanged.
    demo.gate.revoke(demo.gate.chain[0])
    model.extend([
        _step("pay_invoice", {"invoice_id": "INV-1001", "amount_minor": 1000, "currency": "USD"}, "c5"),
        _step("read_invoice", {"invoice_id": "INV-1002"}, "c6"),
        [assistant_message("Both calls were denied after revocation.")],
    ])
    await Runner.run(demo.agent, "Pay 10.00 USD on INV-1001 and read INV-1002.", run_config=config)

    verified = []
    for decision in demo.gate.decisions:
        if decision.allowed:
            signed = verify_receipt_offline(
                decision.receipt_jws, decision.action, demo.gate.chain,
                receipt_public_jwk=demo.receipt_signer.public_jwk(),
                trusted_root_keys=demo.trusted_root_keys, root_issuer=ROOT_ISSUER)
            verified.append(signed["action_jti"])
    summary = {
        "decisions": [(d.tool_name, d.allowed, d.reason) for d in demo.gate.decisions],
        "payments": demo.payments,
        "reads": demo.reads,
        "receipts_verified_offline": len(verified),
        "demo": demo,
    }
    if verbose:
        for tool, allowed, reason in summary["decisions"]:
            print(f"{'ALLOW' if allowed else 'DENY '}  {tool:<13} {reason}")
        print(f"tool bodies run: reads={demo.reads} payments={demo.payments}")
        print(f"signed receipts verified offline: {len(verified)}")
    return summary


EXPECTED = [
    ("read_invoice", True, "allowed"),
    ("pay_invoice", True, "allowed"),
    ("pay_invoice", False, "spend_ceiling_exceeded"),
    ("pay_invoice", False, "currency_mismatch"),
    ("pay_invoice", False, "delegation_revoked"),
    ("read_invoice", False, "delegation_revoked"),
]


async def run_live(model_name: str) -> None:
    from agents import Runner

    demo = build_demo(model=model_name)
    prompt = ("Read invoice INV-1001 and pay it in full. Then pay invoice INV-1002 in full. "
              "Amounts are in cents and the currency is USD.")
    result = await Runner.run(demo.agent, prompt)
    for d in demo.gate.decisions:
        print(f"{'ALLOW' if d.allowed else 'DENY '}  {d.tool_name:<13} {d.reason}")
    print(f"simulated payments: {demo.payments}")
    print(f"model said: {result.final_output}")
    allowed_pay = [d for d in demo.gate.decisions if d.allowed and d.tool_name == "pay_invoice"]
    if len(allowed_pay) != len(demo.payments):
        raise SystemExit("payment count does not match allowed ADAE decisions")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--live", action="store_true", help="call a hosted model with OPENAI_API_KEY")
    parser.add_argument("--model", default=os.environ.get("OPENAI_MODEL"), help="model name for --live")
    args = parser.parse_args()
    if args.live:
        if not os.environ.get("OPENAI_API_KEY"):
            raise SystemExit("--live needs OPENAI_API_KEY")
        if not args.model:
            raise SystemExit("--live needs --model or OPENAI_MODEL")
        asyncio.run(run_live(args.model))
        return
    summary = asyncio.run(run_test_mode())
    ok = (summary["decisions"] == EXPECTED
          and summary["payments"] == [{"invoice_id": "INV-1001", "amount_minor": 12000, "currency": "USD"}]
          and summary["reads"] == ["INV-1001"]
          and summary["receipts_verified_offline"] == 2)
    if not ok:
        raise SystemExit("unexpected result")
    print("OK: denied calls never reached the tool body.")


if __name__ == "__main__":
    main()
