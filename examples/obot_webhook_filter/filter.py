"""Proof of concept: an Obot HTTP webhook filter that checks ADAE delegation chains.

Test environments only. ADAE is alpha and has no independent audit.

Obot sends each matching MCP message as JSON with an optional HMAC-SHA256
signature in ``X-Obot-Signature-256``. A 200 answer accepts the message and any
other status rejects it. For ``tools/call`` this filter reads a signed ADAE
delegation chain from ``params._meta["adae/delegation_chain"]``, verifies it
against the configured root keys, audience and resource, and requires the
action ``mcp.tools.call:<tool name>``. Every decision, accept or reject, is
written as a signed record (compact JWS) to an append-only JSON Lines file.

What this does not do: revocation checks, nonce or call-count enforcement,
binding the last delegatee to the Obot caller identity, or transparency log
anchoring. The full ADAE gateway does those. See README.md.

Run: ``python filter.py --config config.json`` (stdlib HTTP server, port 8000).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import time
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ada_ledger.canonical_json import sha256_json
from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    verify_delegation_chain,
)
from ada_ledger.receipts import sign_jws

DECISION_TYP = "adae-obot-filter-decision+jws"
CHAIN_META_KEY = "adae/delegation_chain"


def valid_obot_signature(body: bytes, header: str | None, secret: str) -> bool:
    if not header:
        return False
    sent = header.removeprefix("sha256=")
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sent, expected)


class DelegationFilter:
    """Pure decision logic, kept apart from HTTP so it can be tested directly."""

    def __init__(self, *, secret: str | None, trusted_root_keys: Mapping[str, Mapping[str, Any]],
                 root_issuer: str, audience: str, resource: str, signer: Any, record_path: Path) -> None:
        self.secret = secret
        self.trusted_root_keys = dict(trusted_root_keys)
        self.root_issuer = root_issuer
        self.audience = audience
        self.resource = resource
        self.signer = signer
        self.record_path = record_path

    def _record(self, *, decision: str, reason_code: str, tool: str | None,
                arguments: Any, chain: Any) -> dict[str, str]:
        digests = []
        if isinstance(chain, list):
            for env in chain:
                try:
                    digests.append(delegation_digest(env))
                except (TypeError, ValueError):
                    digests.append("unhashable")
        payload = {
            "profile": "adae-obot-filter-decision/0",
            "record_id": f"adae-rec-{uuid.uuid4()}",
            "decision": decision,
            "reason_code": reason_code,
            "tool": tool,
            "arguments_sha256": sha256_json(arguments if isinstance(arguments, dict) else {}),
            "delegation_digests": digests,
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
        if not isinstance(chain, list) or not chain:
            return 403, self._record(decision="deny", reason_code="MISSING_DELEGATION_CHAIN",
                                     tool=tool, arguments=arguments, chain=chain)
        try:
            verify_delegation_chain(
                chain, trusted_root_keys=self.trusted_root_keys, expected_root_issuer=self.root_issuer,
                expected_audience=self.audience, required_action=f"mcp.tools.call:{tool}",
                required_resource=self.resource, now=now or datetime.now(UTC))
        except DelegationChainError as exc:
            return 403, self._record(decision="deny", reason_code="DELEGATION_CHECK_FAILED: " + str(exc),
                                     tool=tool, arguments=arguments, chain=chain)
        return 200, self._record(decision="allow", reason_code="DELEGATION_VERIFIED",
                                 tool=tool, arguments=arguments, chain=chain)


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
        signer=signer, record_path=Path(cfg.get("record_path", "decisions.jsonl")))
    serve(flt, args.port)


if __name__ == "__main__":
    main()
