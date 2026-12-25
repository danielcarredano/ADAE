"""Check an ADAE signed delegation chain before an OpenAI Agents SDK tool runs.

The hook is a tool input guardrail. The Agents SDK runs it immediately before a
function tool executes. ADAE verifies the signed delegation chain for the
requested action, resource and amount. A denied call never reaches the tool.
An allowed call gets an Ed25519 signed ADAE receipt that a third party can
verify offline with public keys only.

This module is an example. It keeps call and spend counters and revocations in
process memory. A real host needs a durable ledger, verified workload identity
and a revocation feed. See README.md in this directory for the limits.
"""
from __future__ import annotations

import json
import re
import threading
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ada_ledger.canonical_json import sha256_json
from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    verify_delegation_chain,
)
from ada_ledger.receipts import RECEIPT_TYP, receipt_payload, sign_jws, verify_receipt

ACTION_PROFILE = "adae-example-openai-agents-tool-call/1"
LOG_ORIGIN = "adae-example.local/openai-agents-sdk"
CONSUMER_ID = "openai-agents-sdk-tool-guardrail"
_INVOICE_ID = re.compile(r"INV-[0-9]{4,12}")


@dataclass(frozen=True)
class ToolPolicy:
    """How one function tool maps to an ADAE action."""

    action: str
    spends: bool = False


@dataclass(frozen=True)
class Decision:
    tool_name: str
    allowed: bool
    reason: str
    action: Mapping[str, Any] | None = None
    receipt_jws: str | None = None


class ToolCallDenied(ValueError):
    """The requested tool call is outside the verified delegated authority."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class AdaeToolGate:
    """Host-bound ADAE check for one agent identity and one delegation chain.

    The host builds the gate before the run. The model only supplies tool
    arguments. It never supplies the chain, keys, identity or ceilings.
    """

    chain: Sequence[Mapping[str, Any]]
    trusted_root_keys: Mapping[str, Mapping[str, Any]]
    root_issuer: str
    audience: str
    agent_id: str
    tenant_id: str
    receipt_signer: Any
    tools: Mapping[str, ToolPolicy]
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    decisions: list[Decision] = field(default_factory=list)
    _revoked: set[str] = field(default_factory=set)
    _calls_used: int = 0
    _spend_used: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    # Example-local revocation. A real host reads a signed revocation feed.
    def revoke(self, delegation_envelope: Mapping[str, Any]) -> str:
        digest = delegation_digest(delegation_envelope)
        with self._lock:
            self._revoked.add(digest)
        return digest

    def check(self, tool_name: str, raw_arguments: str) -> Decision:
        """Return allow or deny. Any unexpected error denies."""
        try:
            decision = self._check(tool_name, raw_arguments)
        except ToolCallDenied as exc:
            decision = Decision(tool_name, False, exc.reason)
        except DelegationChainError as exc:
            decision = Decision(tool_name, False, f"delegation_rejected: {exc}")
        except Exception as exc:  # noqa: BLE001 - fail closed on anything unexpected
            decision = Decision(tool_name, False, f"verifier_error: {type(exc).__name__}")
        self.decisions.append(decision)
        return decision

    def _check(self, tool_name: str, raw_arguments: str) -> Decision:
        policy = self.tools.get(tool_name)
        if policy is None:
            raise ToolCallDenied("unknown_tool")
        try:
            arguments = json.loads(raw_arguments or "{}")
        except (TypeError, ValueError) as exc:
            raise ToolCallDenied("invalid_arguments") from exc
        if not isinstance(arguments, dict):
            raise ToolCallDenied("invalid_arguments")
        invoice_id = arguments.get("invoice_id")
        if not isinstance(invoice_id, str) or not _INVOICE_ID.fullmatch(invoice_id):
            raise ToolCallDenied("invalid_arguments")
        amount_minor = 0
        currency: str | None = None
        if policy.spends:
            amount_minor = arguments.get("amount_minor")
            currency = arguments.get("currency")
            if isinstance(amount_minor, bool) or not isinstance(amount_minor, int) or amount_minor <= 0:
                raise ToolCallDenied("invalid_amount")
            if not isinstance(currency, str):
                raise ToolCallDenied("invalid_currency")
        resource = f"invoice:{invoice_id}"
        now = self.clock()

        verified_ids = verify_delegation_chain(
            self.chain,
            trusted_root_keys=self.trusted_root_keys,
            expected_root_issuer=self.root_issuer,
            expected_audience=self.audience,
            required_action=policy.action,
            required_resource=resource,
            now=now,
        )
        terminal = self.chain[-1]["payload"]
        if terminal["delegatee"] != self.agent_id:
            raise ToolCallDenied("agent_is_not_terminal_delegatee")
        digests = [delegation_digest(hop) for hop in self.chain]
        max_calls = min(hop["payload"]["max_calls"] for hop in self.chain)
        max_spend = min(hop["payload"]["max_spend_minor"] for hop in self.chain)

        with self._lock:
            if any(digest in self._revoked for digest in digests):
                raise ToolCallDenied("delegation_revoked")
            if self._calls_used + 1 > max_calls:
                raise ToolCallDenied("call_ceiling_exceeded")
            if policy.spends:
                if currency != terminal["currency"]:
                    raise ToolCallDenied("currency_mismatch")
                if self._spend_used + amount_minor > max_spend:
                    raise ToolCallDenied("spend_ceiling_exceeded")
            # Reserve before the tool runs. A failed tool still consumes budget.
            self._calls_used += 1
            self._spend_used += amount_minor

        action = {
            "profile": ACTION_PROFILE,
            "tool_name": tool_name,
            "action": policy.action,
            "resource": resource,
            "audience": self.audience,
            "agent_id": self.agent_id,
            "amount_minor": amount_minor,
            "currency": currency if policy.spends else terminal["currency"],
            "arguments_digest": sha256_json(arguments),
            "verified_delegation_ids": list(verified_ids),
        }
        issued_at = int(now.timestamp())
        payload = receipt_payload(
            tenant_id=self.tenant_id,
            action_record={
                "jti": str(uuid.uuid4()),
                "action_digest": sha256_json(action),
                "agent_id": self.agent_id,
            },
            chain_digests=digests,
            consumer_id=CONSUMER_ID,
            verification_digest=sha256_json({"verified_ids": list(verified_ids), "digests": digests}),
            epoch=None,
            issued_at=issued_at,
            log_origin=LOG_ORIGIN,
        )
        receipt = sign_jws(payload, self.receipt_signer, RECEIPT_TYP)
        return Decision(tool_name, True, "allowed", action, receipt)

    def guardrail(self):
        """Return an Agents SDK ToolInputGuardrail bound to this gate."""
        from agents import ToolGuardrailFunctionOutput, ToolInputGuardrail

        def adae_delegation_check(data) -> ToolGuardrailFunctionOutput:
            try:
                decision = self.check(data.context.tool_name, data.context.tool_arguments)
            except Exception:  # noqa: BLE001 - never let a verifier error allow a call
                return ToolGuardrailFunctionOutput.reject_content(
                    "ADAE denied this tool call: verifier_error")
            if decision.allowed:
                return ToolGuardrailFunctionOutput.allow(
                    output_info={"adae_receipt": decision.receipt_jws})
            return ToolGuardrailFunctionOutput.reject_content(
                f"ADAE denied this tool call: {decision.reason}",
                output_info={"adae_reason": decision.reason},
            )

        return ToolInputGuardrail(guardrail_function=adae_delegation_check, name="adae_delegation_check")


def verify_receipt_offline(
    receipt_jws: str,
    action: Mapping[str, Any],
    chain: Sequence[Mapping[str, Any]],
    *,
    receipt_public_jwk: Mapping[str, Any],
    trusted_root_keys: Mapping[str, Mapping[str, Any]],
    root_issuer: str,
) -> dict[str, Any]:
    """Verify a receipt with public keys only. No network and no ledger.

    This proves the receipt key signed this action under this chain and that
    the chain authorized it at the receipt time. It cannot prove what the
    revocation state was at that time. That needs the signed revocation feed.
    """
    signed = verify_receipt(receipt_jws, receipt_public_jwk)
    if signed["action_digest"] != sha256_json(dict(action)):
        raise ValueError("receipt does not match the action record")
    if signed["delegation_digests"] != [delegation_digest(hop) for hop in chain]:
        raise ValueError("receipt does not match the delegation chain")
    if not signed["delegatee"] == action["agent_id"] == chain[-1]["payload"]["delegatee"]:
        raise ValueError("receipt delegatee does not match the chain")
    verify_delegation_chain(
        chain,
        trusted_root_keys=trusted_root_keys,
        expected_root_issuer=root_issuer,
        expected_audience=action["audience"],
        required_action=action["action"],
        required_resource=action["resource"],
        now=datetime.fromtimestamp(signed["issued_at"], UTC),
    )
    max_spend = min(hop["payload"]["max_spend_minor"] for hop in chain)
    if not 0 <= action["amount_minor"] <= max_spend:
        raise ValueError("receipt amount exceeds the delegated ceiling")
    return signed
