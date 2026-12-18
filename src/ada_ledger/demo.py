from __future__ import annotations

import argparse
import asyncio
import copy
import json
import threading
import uuid
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from ._mcp_identity import ADAE_SCOPE_EXECUTE, McpPrincipal
from .canonical_json import canonicalize_json, sha256_json
from .evidence import verify_execution_evidence_bundle
from .execution import (
    CloudOperationReferenceExecutor,
    ExecutionGateway,
    PaymentReferenceExecutor,
)
from .interop import SpiffeId, VerifiedSpiffeJwtSvid
from .postgres import LedgerRejected, ReplayDetected

DEMO_TENANT = "aegis-demo-tenant"
DEMO_AGENT = "agent:payments-and-cloud-demo"
DEMO_CLIENT = "adae-demo-workload"
DEMO_EXECUTOR = "spiffe://demo.adae.local/workload/execution-gateway"
DEMO_CHAIN = ("a" * 64, "b" * 64)


class DemoLedger:
    """Explicitly local, in-memory ledger used only by the runnable demo."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.receipts: dict[str, dict[str, Any]] = {}
        self.attempts: dict[str, dict[str, Any]] = {}
        self.events: dict[str, list[dict[str, Any]]] = {}
        self.revoked_digests: set[str] = set()
        self.revocation_events: list[dict[str, Any]] = []
        self.demonstration_events: list[dict[str, Any]] = []
        self.blocked_receipts: dict[str, str] = {}
        self.epoch = 0
        self.acknowledged_epoch = 0

    def add_receipt(self, receipt: dict[str, Any]) -> None:
        jti = str(receipt["action_jti"])
        self.receipts[jti] = copy.deepcopy(receipt)
        self.events[jti] = []

    async def claim_action_execution(
        self,
        *,
        tenant_id: str,
        action_jti: str,
        action_digest: str,
        principal_subject: str,
        oauth_client_id: str,
        executor_id: str,
        allowed_audiences: list[str],
        request_peer: str | None = None,
        peer_dependencies: list[str] | None = None,
        peer_expires_at: int | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            receipt = self.receipts.get(action_jti)
            if receipt is None:
                raise LedgerRejected("demo receipt not found")
            context = receipt["receipt_context"]
            action = context["action_record_json"]
            if (
                tenant_id != DEMO_TENANT
                or context["tenant_id"] != tenant_id
                or action_digest != context["action_digest"]
                or principal_subject != action["principal_subject"]
                or oauth_client_id != action["oauth_client_id"]
                or action["audience"] not in allowed_audiences
                or executor_id != DEMO_EXECUTOR
            ):
                raise LedgerRejected("demo execution identity or receipt binding rejected")
            if self.epoch != self.acknowledged_epoch:
                raise LedgerRejected("demo execution revocation watermark is stale")
            if request_peer is not None and (
                not isinstance(request_peer, str)
                or not request_peer.startswith("spiffe://")
                or not isinstance(peer_dependencies, list)
                or not peer_dependencies
                or any(not isinstance(item, str) or len(item) != 64 for item in peer_dependencies)
                or type(peer_expires_at) is not int
                or peer_expires_at <= int(datetime.now(UTC).timestamp())
            ):
                raise LedgerRejected("demo peer attestation evidence is invalid or expired")
            if self.revoked_digests.intersection(context["delegation_digests"]):
                raise LedgerRejected("demo delegation was revoked before execution")
            if action_jti in self.attempts:
                raise ReplayDetected("demo receipt already has an execution attempt")
            attempt_id = str(uuid.uuid4())
            idempotency_key = f"adae:{tenant_id}:{action_jti}"
            created_at = datetime.now(UTC).isoformat()
            event_json = {
                "profile": "adae-execution-event/1",
                "event_type": "claimed",
                "tenant_id": tenant_id,
                "action_jti": action_jti,
                "action_digest": action_digest,
                "attempt_id": attempt_id,
                "executor_id": executor_id,
                "idempotency_key": idempotency_key,
                "sequence_id": 1,
                "previous_event_digest": None,
                "created_at": created_at,
            }
            event_canonical = canonicalize_json(event_json).decode("utf-8")
            event_digest = sha256_json(event_json)
            event = {
                "sequence_id": 1,
                "event_type": "claimed",
                "event_json": event_json,
                "event_canonical": event_canonical,
                "previous_event_digest": None,
                "event_digest": event_digest,
                "created_at": created_at,
            }
            self.attempts[action_jti] = {
                "id": attempt_id,
                "tenant_id": tenant_id,
                "action_jti": action_jti,
                "action_digest": action_digest,
                "idempotency_key": idempotency_key,
                "executor_id": executor_id,
                "status": "claimed",
                "claimed_at": created_at,
                "completed_at": None,
                "result_json": None,
                "result_digest": None,
                "failure_code": None,
            }
            self.events[action_jti].append(event)
            return {
                "attempt_id": attempt_id,
                "idempotency_key": idempotency_key,
                "status": "claimed",
                "claimed_at": created_at,
                "event_digest": event_digest,
                "receipt_context": copy.deepcopy(context),
            }

    async def complete_action_execution(
        self,
        *,
        tenant_id: str,
        action_jti: str,
        status: str,
        result: dict[str, Any],
        failure_code: str | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            attempt = self.attempts.get(action_jti)
            if tenant_id != DEMO_TENANT or attempt is None or attempt["status"] != "claimed":
                raise ReplayDetected("demo action is missing a claim or already terminal")
            if status not in {"succeeded", "failed", "indeterminate"}:
                raise ValueError("terminal execution status required")
            completed_at = datetime.now(UTC).isoformat()
            result_digest = sha256_json(result)
            previous = self.events[action_jti][-1]
            sequence_id = len(self.events[action_jti]) + 1
            event_json = {
                "profile": "adae-execution-event/1",
                "event_type": status,
                "tenant_id": tenant_id,
                "action_jti": action_jti,
                "attempt_id": attempt["id"],
                "sequence_id": sequence_id,
                "previous_event_digest": previous["event_digest"],
                "result_digest": result_digest,
                "failure_code": failure_code,
                "created_at": completed_at,
            }
            event_canonical = canonicalize_json(event_json).decode("utf-8")
            event_digest = sha256_json(event_json)
            self.events[action_jti].append({
                "sequence_id": sequence_id,
                "event_type": status,
                "event_json": event_json,
                "event_canonical": event_canonical,
                "previous_event_digest": previous["event_digest"],
                "event_digest": event_digest,
                "created_at": completed_at,
            })
            attempt.update({
                "status": status,
                "completed_at": completed_at,
                "result_json": copy.deepcopy(result),
                "result_digest": result_digest,
                "failure_code": failure_code,
            })
            return {"status": status, "completed_at": completed_at,
                    "result_digest": result_digest, "event_digest": event_digest}

    def _append_demo_event(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        sequence_id = len(self.demonstration_events) + 1
        previous = self.demonstration_events[-1]["event_digest"] if self.demonstration_events else None
        event_json = {
            "profile": "adae-demo-control-event/1",
            "event_type": event_type,
            "tenant_id": DEMO_TENANT,
            "action_jti": DEMO_TENANT,
            "sequence_id": sequence_id,
            "previous_event_digest": previous,
            "data": copy.deepcopy(data),
            "created_at": datetime.now(UTC).isoformat(),
        }
        canonical = canonicalize_json(event_json).decode("utf-8")
        record = {
            "sequence_id": sequence_id,
            "event_type": event_type,
            "event_json": event_json,
            "event_canonical": canonical,
            "previous_event_digest": previous,
            "event_digest": sha256_json(event_json),
            "created_at": event_json["created_at"],
        }
        self.demonstration_events.append(record)
        return record

    def revoke(self) -> dict[str, Any]:
        self.epoch += 1
        self.acknowledged_epoch = self.epoch
        self.revoked_digests.add(DEMO_CHAIN[1])
        event = self._append_demo_event("revocation_committed", {
            "revoked_digest": DEMO_CHAIN[1],
            "new_epoch": self.epoch,
            "reason_code": "administrator_revocation_drill",
        })
        self.revocation_events.append(copy.deepcopy(event))
        return event

    def record_blocked_operation(self, action_jti: str, reason: str) -> dict[str, Any]:
        self.blocked_receipts[action_jti] = reason
        return self._append_demo_event("protected_operation_blocked", {
            "action_jti": action_jti,
            "action_digest": self.receipts[action_jti]["receipt_context"]["action_digest"],
            "reason_code": reason,
            "downstream_invoked": False,
        })

    def export_bundle(self) -> dict[str, Any]:
        receipts = []
        for action_jti, value in self.receipts.items():
            receipts.append({
                "receipt_context": copy.deepcopy(value["receipt_context"]),
                "attempt": copy.deepcopy(self.attempts.get(action_jti)),
                "events": copy.deepcopy(self.events[action_jti]),
            })
        bundle: dict[str, Any] = {
            "profile": "adae-enterprise-demo-evidence/1",
            "tenant_id": DEMO_TENANT,
            "exported_at": datetime.now(UTC).isoformat(),
            "revocation_state": {
                "epoch": self.epoch,
                "acknowledged_epoch": self.acknowledged_epoch,
                "revoked_digests": sorted(self.revoked_digests),
            },
            "receipts": receipts,
            "revocation_events": copy.deepcopy(self.revocation_events),
            "demonstration_events": copy.deepcopy(self.demonstration_events),
            "executor_invocation_counts": {
                "payments": self.payment_executor.operation_count,
                "cloud": self.cloud_executor.operation_count,
            },
        }
        bundle["bundle_digest"] = sha256_json(bundle)
        return bundle

    def state(self) -> dict[str, Any]:
        actions = []
        for jti, receipt in self.receipts.items():
            context = receipt["receipt_context"]
            action = context["action_record_json"]
            attempt = self.attempts.get(jti)
            status = attempt["status"] if attempt else (
                "blocked_by_revocation" if jti in self.blocked_receipts else "authorized_not_executed"
            )
            actions.append({
                "action_jti": jti,
                "action_digest": context["action_digest"],
                "action": action["action"],
                "resource": action["resource"],
                "status": status,
                "attempt_id": attempt["id"] if attempt else None,
                "result_digest": attempt["result_digest"] if attempt else None,
                "blocked_reason": self.blocked_receipts.get(jti),
            })
        return {
            "mode": "LOCAL SIMULATION — NO LIVE PAYMENTS OR CLOUD CALLS",
            "tenant_id": DEMO_TENANT,
            "agent": DEMO_AGENT,
            "executor": DEMO_EXECUTOR,
            "epoch": self.epoch,
            "acknowledged_epoch": self.acknowledged_epoch,
            "revoked": bool(self.revoked_digests),
            "actions": actions,
            "payment_invocations": self.payment_executor.operation_count,
            "cloud_invocations": self.cloud_executor.operation_count,
            "recent_events": [
                {"event_type": item["event_type"], "event_digest": item["event_digest"],
                 "created_at": item["created_at"]}
                for item in reversed(self.demonstration_events[-8:])
            ],
        }

    def _init_executors(self) -> None:
        self.payment_executor = PaymentReferenceExecutor()
        self.cloud_executor = CloudOperationReferenceExecutor()


def _make_receipt(
    *, action: str, resource: str, audience: str, parameters: dict[str, Any],
    amount_minor: int = 0, currency: str | None = None,
) -> dict[str, Any]:
    action_jti = str(uuid.uuid4())
    parameters_digest = sha256_json(parameters)
    action_record = {
        "expires_at": int((datetime.now(UTC) + timedelta(hours=1)).timestamp()),
        "jti": action_jti,
        "agent_id": DEMO_AGENT,
        "delegation_digest": DEMO_CHAIN[-1],
        "amount_minor": amount_minor,
        "currency": currency,
        "action": action,
        "resource": resource,
        "audience": audience,
        "principal_subject": DEMO_AGENT,
        "oauth_client_id": DEMO_CLIENT,
        "request_id": str(uuid.uuid4()),
        "parameters": parameters,
        "parameters_digest": parameters_digest,
        "previous_action_digest": None,
    }
    action_digest = sha256_json(action_record)
    action_record["action_digest"] = action_digest
    result_json = {
        "profile": "adae-mcp-authorization/1",
        "tenant_id": DEMO_TENANT,
        "principal_subject": DEMO_AGENT,
        "oauth_client_id": DEMO_CLIENT,
        "organization_id": "acme-demo",
        "policy_updated_at": "2026-11-30T18:00:00+00:00",
        "policy_version": "adae-demo-policy/1",
        "root_issuer": "spiffe://acme.example/authority",
        "delegation_ids": ["demo-root", "demo-agent-delegation"],
        "delegation_digests": list(DEMO_CHAIN),
        "delegation_digest": sha256_json(list(DEMO_CHAIN)),
        "action": action,
        "resource": resource,
        "audience": audience,
        "amount_minor": amount_minor,
        "currency": currency,
        "executor_spiffe_id": DEMO_EXECUTOR,
        "parameters": parameters,
        "parameters_digest": parameters_digest,
    }
    result_digest = sha256_json(result_json)
    verification = {
        "bundle_digest": sha256_json({"action_jti": action_jti, "action_digest": action_digest}),
        "profile_version": "adae-mcp-authorization/1",
        "trust_policy_version": "adae-demo-policy/1",
        "result_digest": result_digest,
        "result_json": result_json,
        "spiffe_identity": {
            "spiffe_id": DEMO_EXECUTOR,
            "trust_domain": "demo.adae.local",
            "svid_audience": ["adae://execution-gateway"],
            "svid_expires_at": int((datetime.now(UTC) + timedelta(hours=1)).timestamp()),
            "svid_key_id": "demo-only-not-a-real-identity",
            "svid_jti": str(uuid.uuid4()),
        },
    }
    context = {
        "tenant_id": DEMO_TENANT,
        "action_jti": action_jti,
        "action_digest": action_digest,
        "action_record_json": action_record,
        "parameters_json": parameters,
        "parameters_digest": parameters_digest,
        "delegation_digests": list(DEMO_CHAIN),
        "verification_json": verification,
        "verification_digest": sha256_json(verification),
        "evidence_digest": result_digest,
        "created_at": datetime.now(UTC).isoformat(),
    }
    return {"action_jti": action_jti, "receipt_context": context}


class EnterpriseDemo:
    def __init__(self) -> None:
        self.ledger = DemoLedger()
        self.ledger._init_executors()
        self.principal = McpPrincipal(
            tenant_id=DEMO_TENANT,
            subject=DEMO_AGENT,
            client_id=DEMO_CLIENT,
            scopes=frozenset({ADAE_SCOPE_EXECUTE}),
        )
        svid = VerifiedSpiffeJwtSvid(
            spiffe_id=SpiffeId("demo.adae.local", "/workload/execution-gateway"),
            audience=("adae://execution-gateway",),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            key_id="demo-only-not-a-real-identity",
            algorithm="EdDSA",
            jwt_id=str(uuid.uuid4()),
            claims={"demo_only": True},
        )
        self.gateway = ExecutionGateway(
            ledger=self.ledger,
            executor_svid=svid,
            executor_svid_audience="adae://execution-gateway",
            adapters=[self.ledger.payment_executor, self.ledger.cloud_executor],
        )
        self.payment_jti: str
        self.cloud_jti: str
        self.after_revoke_jti: str
        for name, receipt in (
            ("payment", _make_receipt(
                action="payment.create", resource="acct_demo_operating_01",
                audience="adae://payments/reference",
                parameters={"beneficiary": "Acme demo vendor invoice 1042"},
                amount_minor=1299, currency="USD",
            )),
            ("cloud", _make_receipt(
                action="cloud.resource.apply", resource="sim://acme-demo/storage-policy",
                audience="adae://cloud/reference",
                parameters={"operation": "update", "desired_state": {"versioning": True, "encryption": "AES256"}},
            )),
            ("after_revoke", _make_receipt(
                action="payment.create", resource="acct_demo_operating_02",
                audience="adae://payments/reference",
                parameters={"beneficiary": "Acme demo next protected payment"},
                amount_minor=2500, currency="USD",
            )),
        ):
            self.ledger.add_receipt(receipt)
            setattr(self, f"{name}_jti", receipt["action_jti"])

    async def execute(self, action_jti: str) -> dict[str, Any]:
        action = self.ledger.receipts[action_jti]["receipt_context"]["action_record_json"]
        outcome = await self.gateway.execute(
            principal=self.principal,
            action_jti=action_jti,
            action_digest=action["action_digest"],
        )
        return {
            "status": outcome.status,
            "action_jti": outcome.action_jti,
            "action_digest": outcome.action_digest,
            "attempt_id": outcome.attempt_id,
            "idempotency_key": outcome.idempotency_key,
            "result": dict(outcome.result),
            "result_digest": outcome.result_digest,
            "event_digest": outcome.event_digest,
        }

    async def execute_after_revocation(self) -> dict[str, Any]:
        action = self.ledger.receipts[self.after_revoke_jti]["receipt_context"]["action_record_json"]
        try:
            await self.gateway.execute(
                principal=self.principal,
                action_jti=self.after_revoke_jti,
                action_digest=action["action_digest"],
            )
        except (LedgerRejected, ReplayDetected) as exc:
            reason = "delegation_revoked_before_execution" if "revoked" in str(exc).lower() else "execution_rejected"
            event = self.ledger.record_blocked_operation(self.after_revoke_jti, reason)
            return {
                "status": "blocked",
                "action_jti": self.after_revoke_jti,
                "reason": reason,
                "downstream_invoked": False,
                "event_digest": event["event_digest"],
            }
        return {"status": "unexpected_allow", "action_jti": self.after_revoke_jti}


def _dashboard_html() -> str:
    return r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ADAE — Enterprise Execution Control</title><style>
:root{font-family:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif;color:#162235;background:#f3f6fa}*{box-sizing:border-box}body{margin:0}.shell{display:grid;grid-template-columns:230px 1fr;min-height:100vh}.side{background:#101d30;color:#e5edf6;padding:26px 18px}.brand{font-weight:800;font-size:23px;letter-spacing:.04em;margin-bottom:32px}.brand i{color:#67d1c4}.nav{padding:11px 12px;color:#aab9ca;border-radius:7px;font-size:13px;margin:3px 0}.nav.active{background:#223954;color:white}.tenant{margin-top:35px;color:#9aadc2;font-size:12px}.main{padding:32px;min-width:0}.top{display:flex;align-items:flex-start;justify-content:space-between;gap:16px}.eyebrow{font-size:11px;letter-spacing:.12em;color:#73839a;font-weight:700}.top h1{font-size:28px;margin:9px 0 5px}.sub{font-size:13px;color:#687990}.local{border:1px solid #edc78c;background:#fff5e8;color:#8b4c0d;padding:9px 12px;border-radius:7px;font-size:11px;font-weight:700}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin:24px 0}.stat,.panel{background:white;border:1px solid #e1e8f0;border-radius:10px}.stat{padding:18px}.label{font-size:12px;color:#708096}.value{font-size:28px;font-weight:750;margin-top:7px}.hint{font-size:11px;color:#8290a1;margin-top:3px}.columns{display:grid;grid-template-columns:1.25fr .9fr;gap:15px}.panel{padding:19px;min-width:0}.panel h2{font-size:15px;margin:0 0 14px}.actions{display:grid;gap:9px}.action{border:1px solid #e1e7ee;border-radius:8px;padding:12px;display:flex;justify-content:space-between;align-items:center;gap:12px}.action b{font-size:13px}.meta{font-size:11px;color:#718096;margin-top:4px}.state{font-size:11px;font-weight:700;color:#60738a;white-space:nowrap}.state.succeeded{color:#157347}.state.blocked{color:#b42318}.state.authorized_not_executed{color:#8a5a00}.controls{display:grid;gap:9px}.btn{padding:11px 13px;border:0;border-radius:7px;background:#18334f;color:white;font-weight:650;font-size:12px;text-align:left;cursor:pointer}.btn.secondary{background:#eaf0f6;color:#1a2d43}.btn.danger{background:#a12d2d}.btn:disabled{opacity:.45;cursor:not-allowed}.notice{padding:12px;border-radius:8px;font-size:12px;line-height:1.5;background:#f2f6fa;color:#4a5d73;margin:12px 0}.notice.warn{background:#fff3e6;color:#8a4a07}.notice.good{background:#e9f6ee;color:#17663c}.revrow{display:flex;justify-content:space-between;border-bottom:1px solid #e8edf2;padding:9px 0;font-size:12px}.mono{font-family:ui-monospace,SFMono-Regular,monospace;overflow-wrap:anywhere;font-size:10px;color:#516176}.events{display:grid;gap:8px}.event{padding:10px;background:#f7f9fb;border-radius:7px;display:flex;gap:10px;align-items:flex-start}.dot{width:8px;height:8px;background:#4b9a7b;border-radius:50%;margin-top:4px;flex:none}.event b{font-size:12px}.event .meta{overflow-wrap:anywhere}.evidence{margin-top:15px;display:flex;justify-content:space-between;align-items:center;gap:16px}.evidence p{margin:4px 0;color:#718096;font-size:12px}.verify{font-size:12px;color:#17663c;margin-top:10px}.result{white-space:pre-wrap;font-family:ui-monospace,monospace;background:#f7f9fb;padding:11px;border-radius:7px;font-size:11px;max-height:180px;overflow:auto;margin-top:10px}.small{font-size:10px;color:#8190a2}@media(max-width:900px){.shell{grid-template-columns:1fr}.side{display:none}.main{padding:18px}.stats{grid-template-columns:repeat(2,1fr)}.columns{grid-template-columns:1fr}.top h1{font-size:23px}.evidence{align-items:flex-start;flex-direction:column}}
</style></head><body><div class="shell"><aside class="side"><div class="brand">ADAE <i>●</i></div><div class="eyebrow" style="color:#8397ae;margin-bottom:9px">CONTROL PLANE</div><div class="nav active">Overview</div><div class="nav">Agents & policies</div><div class="nav">Delegations</div><div class="nav">Execution receipts</div><div class="nav">Revocation</div><div class="nav">Evidence & audit</div><div class="tenant">Tenant: acme-demo<br><span class="small">LOCAL DEMONSTRATION</span></div></aside><main class="main"><div class="top"><div><div class="eyebrow">ACME DEMO ORGANIZATION / SECURITY</div><h1>Execution control center</h1><div class="sub">Receipt verification · single-use execution · live revocation</div></div><div class="local">LOCAL SIMULATION ONLY · NO LIVE SIDE EFFECTS</div></div>
<div class="stats"><div class="stat"><div class="label">Payment simulator effects</div><div class="value" id="payments">0</div><div class="hint">Local in-memory operations</div></div><div class="stat"><div class="label">Cloud simulator effects</div><div class="value" id="cloud">0</div><div class="hint">No AWS API calls</div></div><div class="stat"><div class="label">Current revocation epoch</div><div class="value" id="epoch">0</div><div class="hint" id="ack">Acknowledged: 0</div></div><div class="stat"><div class="label">Protected operation blocked</div><div class="value" id="blocked">No</div><div class="hint">Next action after revoke</div></div></div>
<div class="columns"><section class="panel"><h2>Protected action receipts</h2><div class="actions" id="actions"></div><div class="notice" id="result">Execute the payment and cloud simulations, then revoke the agent and attempt the next protected operation.</div></section><section class="panel"><h2>Administrator controls</h2><div class="notice warn">Revocation is committed before the next call. The execution boundary checks the current ledger and denies the action before any adapter is invoked.</div><div class="controls"><button class="btn" id="pay">1 · Run payment reference action</button><button class="btn" id="cloudBtn">2 · Run cloud reference operation</button><button class="btn danger" id="revoke">3 · Revoke agent delegation</button><button class="btn secondary" id="attempt">4 · Attempt next protected operation</button><button class="btn secondary" id="reset">Reset demonstration</button></div><div class="revrow"><span>Authenticated principal</span><b>agent:payments-and-cloud-demo</b></div><div class="revrow"><span>Executor workload</span><b>SPIFFE demo identity</b></div><div class="revrow"><span>Delegation state</span><b id="delegationState">Active</b></div><div class="revrow"><span>Revocation watermark</span><b id="watermark">Fresh</b></div></section></div>
<section class="panel evidence"><div><h2 style="margin-bottom:5px">Execution evidence</h2><p>Canonical JSON (RFC 8785) · SHA-256 receipts · hash-linked execution and revocation events</p><div class="mono" id="bundleDigest">Bundle digest will appear after export.</div><div id="verifyResult" class="verify"></div></div><div class="controls" style="min-width:190px"><button class="btn" id="verify">Check evidence consistency</button><a class="btn secondary" href="/api/evidence" download="adae-demo-evidence.json" style="text-decoration:none">Export evidence JSON</a></div></section>
<section class="panel" style="margin-top:15px"><h2>Live audit timeline</h2><div class="events" id="events"><div class="meta">No events yet.</div></div></section><div class="small" style="margin-top:15px">This dashboard uses an in-memory demonstration ledger and fixture identity. It is not a production tenant or deployment. Production gateway configuration requires host-verified OIDC and SPIFFE credentials plus a PostgreSQL migration.</div></main></div>
<script>
const el=id=>document.getElementById(id);async function api(path,method='GET'){const r=await fetch(path,{method,headers:{'Content-Type':'application/json'}});const j=await r.json();if(!r.ok)throw new Error(j.error||'request_failed');return j}
function statusClass(s){return s==='succeeded'?'succeeded':s==='blocked_by_revocation'?'blocked':s==='authorized_not_executed'?'authorized_not_executed':'state'}
async function refresh(){const s=await api('/api/state');el('payments').textContent=s.payment_invocations;el('cloud').textContent=s.cloud_invocations;el('epoch').textContent=s.epoch;el('ack').textContent='Acknowledged: '+s.acknowledged_epoch;const blocked=s.actions.some(a=>a.status==='blocked_by_revocation');el('blocked').textContent=blocked?'Yes':'No';el('delegationState').textContent=s.revoked?'Revoked':'Active';el('watermark').textContent=s.epoch===s.acknowledged_epoch?'Fresh':'Stale';el('actions').innerHTML=s.actions.map(a=>`<div class="action"><div><b>${a.action}</b><div class="meta">${a.resource}<br>Receipt ${a.action_jti.slice(0,12)}… · ${a.action_digest.slice(0,16)}…</div></div><span class="state ${statusClass(a.status)}">${a.status.replaceAll('_',' ')}</span></div>`).join('');el('events').innerHTML=s.recent_events.length?s.recent_events.map(e=>`<div class="event"><span class="dot"></span><div><b>${e.event_type.replaceAll('_',' ')}</b><div class="meta">${e.created_at} · ${e.event_digest.slice(0,24)}…</div></div></div>`).join(''):'<div class="meta">No events yet.</div>';el('attempt').disabled=!s.revoked;el('revoke').disabled=s.revoked;el('pay').disabled=s.revoked;el('cloudBtn').disabled=s.revoked;}
async function run(path){try{const r=await api(path,'POST');el('result').textContent=JSON.stringify(r,null,2);await refresh()}catch(e){el('result').textContent=e.message}}
el('pay').onclick=()=>run('/api/run/payment');el('cloudBtn').onclick=()=>run('/api/run/cloud');el('revoke').onclick=()=>run('/api/revoke');el('attempt').onclick=()=>run('/api/attempt-after-revoke');el('reset').onclick=()=>run('/api/reset');el('verify').onclick=async()=>{try{const v=await api('/api/verify');el('verifyResult').textContent=`✓ Hashes consistent · ${v.receipt_count} receipts · ${v.revocation_event_count} revocation event(s) · ${v.demonstration_event_count} control events` ;el('bundleDigest').textContent='Bundle SHA-256: '+v.bundle_digest;await refresh()}catch(e){el('verifyResult').textContent='Verification failed: '+e.message}};refresh();
</script></body></html>'''


def create_handler(demo: EnterpriseDemo):
    class Handler(BaseHTTPRequestHandler):
        def _json(self, value: Any, *, status: int = 200, download: bool = False) -> None:
            body = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if download:
                self.send_header("Content-Disposition", 'attachment; filename="adae-demo-evidence.json"')
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/":
                body = _dashboard_html().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/api/state":
                self._json(demo.ledger.state())
                return
            if path == "/api/evidence":
                self._json(demo.ledger.export_bundle(), download=True)
                return
            if path == "/api/verify":
                bundle = demo.ledger.export_bundle()
                verified = verify_execution_evidence_bundle(bundle)
                self._json({**verified, "bundle_digest": bundle["bundle_digest"]})
                return
            self._json({"error": "not_found"}, status=404)

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            try:
                if path == "/api/run/payment":
                    value = asyncio.run(demo.execute(demo.payment_jti))
                elif path == "/api/run/cloud":
                    value = asyncio.run(demo.execute(demo.cloud_jti))
                elif path == "/api/revoke":
                    event = demo.ledger.revoke()
                    value = {"status": "revoked", "epoch": demo.ledger.epoch,
                             "event_digest": event["event_digest"]}
                elif path == "/api/attempt-after-revoke":
                    value = asyncio.run(demo.execute_after_revocation())
                elif path == "/api/reset":
                    fresh = EnterpriseDemo()
                    demo.__dict__.update(fresh.__dict__)
                    value = {"status": "reset"}
                else:
                    self._json({"error": "not_found"}, status=404)
                    return
                self._json(value)
            except (ExecutionError, LedgerRejected, ReplayDetected, ValueError) as exc:
                self._json({"error": str(exc), "fail_closed": True}, status=409)
            except (OSError, TypeError, KeyError, RuntimeError):
                self._json({"error": "demo_operation_failed", "fail_closed": True}, status=500)

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    return Handler


class ExecutionError(RuntimeError):
    """Demo HTTP adapter wrapper for a rejected execution request."""


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the ADAE local enterprise execution demo")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    demo = EnterpriseDemo()
    server = ThreadingHTTPServer((args.host, args.port), create_handler(demo))
    print(f"ADAE local demo listening on http://{args.host}:{args.port}")
    print("SIMULATION ONLY: no payment processor or cloud provider is connected.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
