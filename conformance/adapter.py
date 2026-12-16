"""Adapter interface between the conformance runner and an implementation.

An implementation under test answers one question per vector: is this input
valid? ``LocalAdapter`` calls this library; ``HttpAdapter`` POSTs the vector to
``<base_url>/conformance/<suite>`` and expects ``{"valid": bool, "reason": str}``
— a few dozen lines of glue let any other implementation (Go, Rust, a hosted
gateway) run the same suite.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any, Protocol


class ConformanceAdapter(Protocol):
    name: str

    def evaluate(self, vector: dict[str, Any]) -> dict[str, Any]: ...


class LocalAdapter:
    """This Python implementation (ada_ledger)."""

    name = "ada_ledger"

    def evaluate(self, vector: dict[str, Any]) -> dict[str, Any]:
        handler = getattr(self, "_" + vector["suite"])
        try:
            handler(vector["input"], vector["now"])
        except Exception as exc:  # noqa: BLE001 - any rejection is "invalid"
            return {"valid": False, "reason": f"{type(exc).__name__}: {exc}"[:300]}
        return {"valid": True, "reason": None}

    @staticmethod
    def _now(epoch: int) -> datetime:
        return datetime.fromtimestamp(epoch, UTC)

    def _delegation(self, data, now):
        from ada_ledger.delegation import verify_delegation_chain

        verify_delegation_chain(
            data["chain"], trusted_root_keys=data["trusted_root_keys"], expected_root_issuer=data["expected_root_issuer"],
            expected_audience=data["audience"], required_action=data["action"], required_resource=data["resource"],
            now=self._now(now),
        )

    _attenuation = _delegation

    def _revocation(self, data, now):
        from ada_ledger.revocation_authority import verify_revocation_request

        verify_revocation_request(
            data["request"], tenant_id=data["tenant_id"], tenant_authority_keys=data["tenant_authority_keys"],
            tenant_authority_subjects=data["tenant_authority_subjects"], scope_chain=data["scope_chain"],
            trusted_root_keys=data["trusted_root_keys"], now=self._now(now),
        )

    def _binding(self, data, now):
        from ada_ledger.binding import verify_delegatee_proof

        verify_delegatee_proof(
            data["proof"], delegatee_key=data["delegatee_key"], audience=data["audience"], tenant_id=data["tenant_id"],
            action=data["action"], chain_digests=data["chain_digests"], cnf_x5t_s256=data["cnf_x5t_s256"],
            now=self._now(now),
        )

    def _receipts(self, data, now):
        from ada_ledger.receipts import verify_receipt

        verify_receipt(data["receipt"], data["key"])

    def _checkpoints(self, data, now):
        from ada_ledger.tlog import NoteVerifier, verify_checkpoint, verify_inclusion
        from ada_ledger.transparency import verify_consistency_proof

        if "inclusion" in data:
            item = data["inclusion"]
            if not verify_inclusion(item["leaf_hash"], index=item["index"], tree_size=item["tree_size"],
                                    proof=item["proof"], root_hash=item["root_hash"]):
                raise ValueError("inclusion proof failed")
            return
        if "consistency" in data:
            item = data["consistency"]
            if not verify_consistency_proof(old_size=item["old_size"], new_size=item["new_size"],
                                            old_root_hash=item["old_root"], new_root_hash=item["new_root"],
                                            proof=item["proof"]):
                raise ValueError("consistency proof failed")
            return
        verify_checkpoint(
            data["checkpoint"], log_verifier=NoteVerifier.parse(data["log_key"]),
            witness_verifiers=[NoteVerifier.parse(item) for item in data["witness_keys"]],
            quorum=data["quorum"], expected_origin=data["origin"], now=now,
        )

    def _liability(self, data, now):
        from ada_ledger.cross_org_responsibility import verify_responsibility_statement

        verify_responsibility_statement(
            data["statement"], tenant_id=data["tenant_id"], hop_index=data["hop_index"], hop_digest=data["hop_digest"],
            delegator_principal=data["delegator_principal"], delegatee_principal=data["delegatee_principal"],
            delegator_org=data["delegator_org"], delegatee_org=data["delegatee_org"],
            delegator_org_keys=data["delegator_org_keys"], delegatee_org_keys=data["delegatee_org_keys"],
            registered_terms={(a, b): c for a, b, c in data["registered_terms"]}, currency=data["currency"], now=now,
        )


class HttpAdapter:
    """Any implementation exposing ``POST /conformance/<suite>``."""

    def __init__(self, base_url: str, *, timeout: float = 10.0, name: str | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.name = name or self.base_url

    def evaluate(self, vector: dict[str, Any]) -> dict[str, Any]:
        request = urllib.request.Request(
            f"{self.base_url}/conformance/{vector['suite']}", method="POST",
            data=json.dumps(vector).encode(), headers={"Content-Type": "application/json"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=self.timeout) as response:
                body = json.loads(response.read())
        except (urllib.error.URLError, ValueError, TimeoutError) as exc:
            return {"valid": None, "reason": f"adapter_error: {exc}"}
        if not isinstance(body, dict) or not isinstance(body.get("valid"), bool):
            return {"valid": None, "reason": "adapter_error: response must be {valid: bool}"}
        return body


def serve_local_adapter(host: str = "127.0.0.1", port: int = 0):
    """Expose LocalAdapter over HTTP (reference server for HttpAdapter)."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    adapter = LocalAdapter()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            vector = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            body = json.dumps(adapter.evaluate(vector)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    return ThreadingHTTPServer((host, port), Handler)
