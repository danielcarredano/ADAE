"""The OpenAI Agents SDK example checks ADAE delegation before a tool runs.

Skipped when the optional openai-agents package is not installed.
Install it with: pip install -e '.[openai-agents]'
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import pytest

try:
    version("openai-agents")
except PackageNotFoundError:
    pytest.skip("openai-agents is not installed", allow_module_level=True)
pytest.importorskip("agents.testing")

from ada_ledger.receipts import ReceiptError

EXAMPLE_DIR = Path(__file__).resolve().parents[1] / "examples" / "openai_agents_sdk"


def _load(name: str):
    if str(EXAMPLE_DIR) not in sys.path:
        sys.path.insert(0, str(EXAMPLE_DIR))
    spec = importlib.util.spec_from_file_location(f"adae_oai_example_{name}", EXAMPLE_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def run_module():
    return _load("run")


@pytest.fixture(scope="module")
def summary(run_module, monkeypatch_module):
    return asyncio.run(run_module.run_test_mode(verbose=False))


@pytest.fixture(scope="module")
def monkeypatch_module():
    patch = pytest.MonkeyPatch()
    patch.delenv("OPENAI_API_KEY", raising=False)
    yield patch
    patch.undo()


def test_runner_allows_reads_and_blocks_over_ceiling_and_revoked(run_module, summary):
    assert summary["decisions"] == run_module.EXPECTED
    assert summary["reads"] == ["INV-1001"]
    assert summary["payments"] == [{"invoice_id": "INV-1001", "amount_minor": 12000, "currency": "USD"}]
    assert summary["receipts_verified_offline"] == 2


def test_offline_receipt_verification_rejects_tampering(run_module, summary):
    gate_module = sys.modules["adae_tool_gate"]
    demo = summary["demo"]
    allowed = [d for d in demo.gate.decisions if d.allowed]
    kwargs = {"receipt_public_jwk": demo.receipt_signer.public_jwk(),
              "trusted_root_keys": demo.trusted_root_keys, "root_issuer": run_module.ROOT_ISSUER}
    pay = allowed[1]
    gate_module.verify_receipt_offline(pay.receipt_jws, pay.action, demo.gate.chain, **kwargs)

    bigger = dict(pay.action, amount_minor=40000)
    with pytest.raises(ValueError, match="action record"):
        gate_module.verify_receipt_offline(pay.receipt_jws, bigger, demo.gate.chain, **kwargs)

    head, body, sig = pay.receipt_jws.split(".")
    forged = f"{head}.{body}.{sig[:-2]}{'AA' if sig[-2:] != 'AA' else 'BA'}"
    with pytest.raises(ReceiptError):
        gate_module.verify_receipt_offline(forged, pay.action, demo.gate.chain, **kwargs)

    other = run_module.build_demo()
    with pytest.raises(ValueError, match="delegation chain"):
        gate_module.verify_receipt_offline(pay.receipt_jws, pay.action, other.gate.chain, **kwargs)


def test_gate_denies_out_of_scope_bad_arguments_and_unknown_tools(run_module):
    gate = run_module.build_demo().gate
    assert gate.check("read_invoice", json.dumps({"invoice_id": "INV-9999"})).reason.startswith(
        "delegation_rejected")
    assert gate.check("read_invoice", "not json").reason == "invalid_arguments"
    assert gate.check("pay_invoice", json.dumps(
        {"invoice_id": "INV-1001", "amount_minor": -5, "currency": "USD"})).reason == "invalid_amount"
    assert gate.check("delete_invoice", json.dumps({"invoice_id": "INV-1001"})).reason == "unknown_tool"
    assert not any(d.allowed for d in gate.decisions)


def test_gate_fails_closed_on_tampered_chain_and_call_ceiling(run_module):
    demo = run_module.build_demo()
    gate = demo.gate
    tampered = [dict(hop) for hop in gate.chain]
    tampered[1] = {"payload": dict(tampered[1]["payload"], max_spend_minor=10**9),
                   "signature": tampered[1]["signature"]}
    gate.chain = tampered
    decision = gate.check("pay_invoice", json.dumps(
        {"invoice_id": "INV-1001", "amount_minor": 100, "currency": "USD"}))
    assert not decision.allowed and decision.reason.startswith("delegation_rejected")

    gate = run_module.build_demo().gate
    read = json.dumps({"invoice_id": "INV-1001"})
    results = [gate.check("read_invoice", read).allowed for _ in range(11)]
    assert results == [True] * 10 + [False]
    assert gate.decisions[-1].reason == "call_ceiling_exceeded"


def test_guardrail_hook_rejects_when_the_verifier_raises(run_module):
    from agents import ToolGuardrailFunctionOutput  # noqa: F401
    from agents.tool_context import ToolContext
    from agents.tool_guardrails import ToolInputGuardrailData

    demo = run_module.build_demo()

    def boom(tool_name, raw):
        raise RuntimeError("ledger unavailable")

    demo.gate.check = boom
    guardrail = demo.gate.guardrail()
    context = ToolContext(context=None, tool_name="pay_invoice", tool_call_id="c1",
                          tool_arguments=json.dumps({"invoice_id": "INV-1001", "amount_minor": 1,
                                                     "currency": "USD"}))
    result = asyncio.run(guardrail.run(ToolInputGuardrailData(context=context, agent=demo.agent)))
    assert result.behavior["type"] == "reject_content"
    assert demo.payments == []
