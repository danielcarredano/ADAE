"""Proof of concept: an Obot HTTP webhook filter that checks ADAE delegation chains.

Test environments only. ADAE is alpha and has no independent audit.

Obot sends each matching MCP message as JSON with an optional HMAC-SHA256
signature in ``X-Obot-Signature-256``. A 200 answer accepts the message and any
other status rejects it. For ``tools/call`` this filter reads a signed ADAE
delegation chain from ``params._meta["adae/delegation_chain"]``, verifies it
against the configured root keys, audience and resource, and requires the
action ``mcp.tools.call:<tool name>``. It then requires an existing ADAE
``adae-delegatee-pop/1`` proof from ``params._meta["adae/delegatee_proof"]``.
The proof is checked with ``ada_ledger.binding.verify_delegatee_proof`` against
the signing key the chain delegates to its last hop. It must cover this exact
tool call and be fresh, and its ``jti`` is accepted once per process. Every
decision, accept or reject, is written as a signed record (compact JWS) to an
append-only JSON Lines file.

What this does not do: revocation checks, call-count or budget enforcement, a
shared or durable replay store, binding the delegatee key to the Obot user
identity, or transparency log anchoring. See README.md.

Run: ``python filter.py --config config.json`` (stdlib HTTP server, port 8000).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import threading
import time
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ada_ledger.binding import CrossLayerBindingError, verify_delegatee_proof
from ada_ledger.canonical_json import sha256_json
from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    verify_delegation_chain,
)
from ada_ledger.receipts import sign_jws
from ada_ledger.trust import jwk_thumbprint

DECISION_TYP = "adae-obot-filter-decision+jws"
DECISION_PROFILE = "adae-obot-filter-decision/1"
CHAIN_META_KEY = "adae/delegation_chain"
PROOF_META_KEY = "adae/delegatee_proof"
TOOL_ACTION_PREFIX = "mcp.tools.call:"


def tool_call_action(tool: str, arguments: Mapping[str, Any] | None, *,
                     audience: str, resource: str) -> dict[str, Any]:
    """The action claim a delegatee signs for one tool call.

    The caller passes this to ``ada_ledger.binding.create_delegatee_proof`` and
    the filter rebuilds it from the message to verify the proof.
    """
    return {
        "action": TOOL_ACTION_PREFIX + tool,
        "resource": resource,
        "audience": audience,
        "amount_minor": 0,
        "currency": None,
        "parameters": dict(arguments or {}),
    }


def valid_obot_signature(body: bytes, header: str | None, secret: str) -> bool:
    if not header:
        return False
    sent = header.removeprefix("sha256=")
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sent, expected)


class DelegationFilter:
    """Pure decision logic, kept apart from HTTP so it can be tested directly."""

    def __init__(self, *, secret: str | None, trusted_root_keys: Mapping[str, Mapping[str, Any]],
                 root_issuer: str, audience: str, resource: str, signer: Any, record_path: Path,
                 tenant_id: str, pop_audience: str | None = None) -> None:
        self.secret = secret
        self.trusted_root_keys = dict(trusted_root_keys)
        self.root_issuer = root_issuer
        self.audience = audience
        self.resource = resource
        self.signer = signer
        self.record_path = record_path
        self.tenant_id = tenant_id
        self.pop_audience = pop_audience or audience
        # Replay guard: proof jti values seen by this process, kept until the proof expires.
        # It is in memory only. It is not shared between replicas and is lost on restart.
        self._seen_jti: dict[str, int] = {}
        self._jti_lock = threading.Lock()

    def _consume_jti(self, jti: str, exp: int, now_epoch: int) -> bool:
        with self._jti_lock:
            for key in [k for k, until in self._seen_jti.items() if until < now_epoch]:
                del self._seen_jti[key]
            if jti in self._seen_jti:
                return False
            self._seen_jti[jti] = exp + 1
            return True

    def _record(self, *, decision: str, reason_code: str, tool: str | None,
                arguments: Any, chain: Any, delegatee_key: Any = None,
                pop_jti: str | None = None) -> dict[str, str]:
        digests = []
        if isinstance(chain, list):
            for env in chain:
                try:
                    digests.append(delegation_digest(env))
                except (TypeError, ValueError):
                    digests.append("unhashable")
        try:
            key_thumbprint = jwk_thumbprint(delegatee_key) if isinstance(delegatee_key, Mapping) else None
        except (TypeError, ValueError, KeyError):
            key_thumbprint = None
        payload = {
            "profile": DECISION_PROFILE,
            "record_id": f"adae-rec-{uuid.uuid4()}",
            "decision": decision,
            "reason_code": reason_code,
            "tool": tool,
            "arguments_sha256": sha256_json(arguments if isinstance(arguments, dict) else {}),
            "delegation_digests": digests,
            "delegatee_key_thumbprint": key_thumbprint,
            "pop_jti": pop_jti,
            "audience": self.audience,
            "resource": self.resource,
            "decided_at": int(time.time()),
        }
        jws = sign_jws(payload, self.signer, DECISION_TYP)
        with self.record_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"record_id": payload["record_id"], "jws": jws}) + "\n")
        return {"decision": decision, "reason_code": reason_code, "record_id": payload["record_id"],
                "record_sha256": hashlib.sha256(jws.encode("ascii")).hexdigest()}

    def decide(self, body: bytes, signature_header: str | None,
               now: datetime | None = None) -> tuple[int, dict[str, str]]:
        if self.secret is not None and not valid_obot_signature(body, signature_header, self.secret):
            return 401, {"decision": "deny", "reason_code": "BAD_WEBHOOK_SIGNATURE"}
        try:
            message = json.loads(body)
        except json.JSONDecodeError:
            return 400, {"decision": "deny", "reason_code": "MALFORMED_MESSAGE"}
        if not isinstance(message, dict) or message.get("method") != "tools/call":
            return 200, {"decision": "allow", "reason_code": "NOT_A_TOOL_CALL"}
        params = message.get("params") or {}
        tool = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        meta = params.get("_meta") if isinstance(params, dict) else None
        chain = meta.get(CHAIN_META_KEY) if isinstance(meta, dict) else None
        if not isinstance(tool, str) or not tool:
            return 403, self._record(decision="deny", reason_code="MISSING_TOOL_NAME",
                                     tool=None, arguments=arguments, chain=chain)
        if arguments is not None and not isinstance(arguments, dict):
            return 403, self._record(decision="deny", reason_code="MALFORMED_ARGUMENTS",
                                     tool=tool, arguments=None, chain=chain)
        if not isinstance(chain, list) or not chain:
            return 403, self._record(decision="deny", reason_code="MISSING_DELEGATION_CHAIN",
                                     tool=tool, arguments=arguments, chain=chain)
        current = now or datetime.now(UTC)
        try:
            verify_delegation_chain(
                chain, trusted_root_keys=self.trusted_root_keys, expected_root_issuer=self.root_issuer,
                expected_audience=self.audience, required_action=TOOL_ACTION_PREFIX + tool,
                required_resource=self.resource, now=current)
        except DelegationChainError as exc:
            return 403, self._record(decision="deny", reason_code="DELEGATION_CHECK_FAILED: " + str(exc),
                                     tool=tool, arguments=arguments, chain=chain)
        delegatee_key = chain[-1]["payload"]["delegatee_signing_key"]
        proof = meta.get(PROOF_META_KEY) if isinstance(meta, dict) else None
        if not isinstance(proof, str) or not proof:
            return 403, self._record(decision="deny", reason_code="MISSING_DELEGATEE_PROOF", tool=tool,
                                     arguments=arguments, chain=chain, delegatee_key=delegatee_key)
        try:
            pop = verify_delegatee_proof(
                proof, delegatee_key=delegatee_key, audience=self.pop_audience, tenant_id=self.tenant_id,
                action=tool_call_action(tool, arguments, audience=self.audience, resource=self.resource),
                chain_digests=[delegation_digest(env) for env in chain], now=current)
        except (CrossLayerBindingError, ValueError, TypeError, KeyError) as exc:
            return 403, self._record(decision="deny", reason_code="DELEGATEE_PROOF_INVALID: " + str(exc),
                                     tool=tool, arguments=arguments, chain=chain, delegatee_key=delegatee_key)
        if not self._consume_jti(pop["jti"], pop["exp"], int(current.timestamp())):
            return 403, self._record(decision="deny", reason_code="DELEGATEE_PROOF_REPLAYED", tool=tool,
                                     arguments=arguments, chain=chain, delegatee_key=delegatee_key,
                                     pop_jti=pop["jti"])
        return 200, self._record(decision="allow", reason_code="DELEGATION_AND_POP_VERIFIED", tool=tool,
                                 arguments=arguments, chain=chain, delegatee_key=delegatee_key,
                                 pop_jti=pop["jti"])


def serve(flt: DelegationFilter, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 1 << 20:
                self.send_error(413)
                return
            body = self.rfile.read(length)
            status, answer = flt.decide(body, self.headers.get("X-Obot-Signature-256"))
            raw = json.dumps(answer).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


def main() -> None:
    from ada_ledger.signing import LocalEd25519Signer

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    signer = LocalEd25519Signer.from_seed_file(cfg["record_signing_seed_file"], cfg["record_signing_kid"])
    flt = DelegationFilter(
        secret=cfg.get("webhook_secret"), trusted_root_keys=cfg["trusted_root_keys"],
        root_issuer=cfg["root_issuer"], audience=cfg["audience"], resource=cfg["resource"],
        signer=signer, record_path=Path(cfg.get("record_path", "decisions.jsonl")),
        tenant_id=cfg["tenant_id"], pop_audience=cfg.get("pop_audience"))
    serve(flt, args.port)


if __name__ == "__main__":
    main()
