"""Proof of concept: signed ADAE delegation evidence as a Cerbos policy input.

Test environments only. ADAE is alpha and has no independent audit.

Flow:

1. Verify an ADAE delegation chain with ``ada_ledger.delegation.verify_delegation_chain``
   against trusted root keys, the root issuer, the audience and the resource.
2. Verify the caller's existing ADAE ``adae-delegatee-pop/1`` proof with
   ``ada_ledger.binding.verify_delegatee_proof``. The key is the signing key the
   chain delegates to its last hop. The proof must cover this exact tool call
   and be fresh. Its ``jti`` is accepted once per process. A caller that fails
   this step is denied here and Cerbos is not called.
3. Map the verified claims into a Cerbos ``CheckResources`` request. The leaf
   delegatee becomes the principal. Its delegator, root principal, delegated
   tools, resources and expiry become principal attributes. ``caller_bound`` is
   true. The tool becomes an ``mcp_tool`` resource and the action is ``call``.
4. Send the request to a Cerbos PDP. The sample policy in ``policies/`` allows
   ``call`` only when the evidence is marked verified, the caller is bound, the tool is in the
   verified delegated scope, the server is a delegated resource and the
   delegation has not expired.

Fail closed: unverified evidence or an unverified caller is denied here without
calling Cerbos, and any transport error or unexpected answer from Cerbos is a deny.

What this does not do: revocation checks, call-count or budget enforcement, a
shared or durable replay store, or binding the delegatee key to a TLS
certificate or a user session. See README.md.

Run a self-contained demo against a local PDP:
``python cerbos_input.py --demo --pdp http://localhost:3592``
"""
from __future__ import annotations

import argparse
import json
import threading
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ada_ledger.binding import CrossLayerBindingError, verify_delegatee_proof
from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    verify_delegation_chain,
)

TOOL_ACTION_PREFIX = "mcp.tools.call:"
RESOURCE_KIND = "mcp_tool"
CERBOS_ACTION = "call"
PRINCIPAL_ROLE = "adae_delegate"

Transport = Callable[[str, Mapping[str, Any]], Mapping[str, Any]]


def tool_call_action(tool: str, arguments: Mapping[str, Any] | None, *,
                     audience: str, resource: str) -> dict[str, Any]:
    """The action claim a delegatee signs with ``create_delegatee_proof`` for one tool call."""
    return {
        "action": TOOL_ACTION_PREFIX + tool,
        "resource": resource,
        "audience": audience,
        "amount_minor": 0,
        "currency": None,
        "parameters": dict(arguments or {}),
    }


class ReplayGuard:
    """Accepts each proof ``jti`` once until it expires.

    In memory and per process only. It is not shared between replicas and is
    lost on restart.
    """

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def consume(self, jti: str, exp: int, now_epoch: int) -> bool:
        with self._lock:
            for key in [k for k, until in self._seen.items() if until < now_epoch]:
                del self._seen[key]
            if jti in self._seen:
                return False
            self._seen[jti] = exp + 1
            return True


_DEFAULT_REPLAY_GUARD = ReplayGuard()


def verify_caller(
    proof: str | None,
    chain: Sequence[Mapping[str, Any]],
    *,
    tool: str,
    arguments: Mapping[str, Any] | None,
    tenant_id: str,
    pop_audience: str,
    audience: str,
    resource: str,
    replay_guard: ReplayGuard,
    now: datetime,
) -> dict[str, Any]:
    """Verify the delegatee PoP for a chain that already passed ``verify_evidence``.

    Returns ``{"caller_bound": bool, "reason_code", "detail", "jti"}``.
    """
    if not isinstance(proof, str) or not proof:
        return {"caller_bound": False, "reason_code": "MISSING_DELEGATEE_PROOF", "detail": "", "jti": None}
    try:
        pop = verify_delegatee_proof(
            proof, delegatee_key=chain[-1]["payload"]["delegatee_signing_key"], audience=pop_audience,
            tenant_id=tenant_id, action=tool_call_action(tool, arguments, audience=audience, resource=resource),
            chain_digests=[delegation_digest(env) for env in chain], now=now)
    except (CrossLayerBindingError, ValueError, TypeError, KeyError) as exc:
        return {"caller_bound": False, "reason_code": "DELEGATEE_PROOF_INVALID", "detail": str(exc), "jti": None}
    if not replay_guard.consume(pop["jti"], pop["exp"], int(now.timestamp())):
        return {"caller_bound": False, "reason_code": "DELEGATEE_PROOF_REPLAYED", "detail": "", "jti": pop["jti"]}
    return {"caller_bound": True, "reason_code": "", "detail": "", "jti": pop["jti"]}


def _rfc3339(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def verify_evidence(
    chain: Sequence[Mapping[str, Any]],
    *,
    trusted_root_keys: Mapping[str, Mapping[str, Any]],
    root_issuer: str,
    audience: str,
    resource: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify a delegation chain and return the claims Cerbos needs.

    The verified tool scope is the set of leaf ``mcp.tools.call:<tool>`` actions
    that pass ``verify_delegation_chain``. The verifier requires each action to
    be present in every hop and each child to be a subset of its parent, so a
    leaf action that passes is authorized by the whole chain.

    The result always has ``verified``. When it is false, ``delegated_tools``
    is empty and ``reason`` says why.
    """
    current = now or datetime.now(UTC)
    unverified: dict[str, Any] = {"verified": False, "delegated_tools": [], "reason": ""}
    if not isinstance(chain, Sequence) or isinstance(chain, (str, bytes)) or not chain:
        return {**unverified, "reason": "chain must be a non-empty sequence"}
    leaf = chain[-1]
    payload = leaf.get("payload") if isinstance(leaf, Mapping) else None
    actions = payload.get("actions") if isinstance(payload, Mapping) else None
    if not isinstance(actions, list):
        return {**unverified, "reason": "leaf delegation has no action list"}
    tools: list[str] = []
    first_error = ""
    for action in actions:
        if not isinstance(action, str) or not action.startswith(TOOL_ACTION_PREFIX):
            continue
        tool = action.removeprefix(TOOL_ACTION_PREFIX)
        if not tool:
            continue
        try:
            verify_delegation_chain(
                chain, trusted_root_keys=trusted_root_keys, expected_root_issuer=root_issuer,
                expected_audience=audience, required_action=action,
                required_resource=resource, now=current)
        except (DelegationChainError, ValueError) as exc:
            first_error = first_error or str(exc)
            continue
        tools.append(tool)
    if not tools:
        return {**unverified, "reason": first_error or "leaf delegation grants no mcp.tools.call actions"}
    payloads = [env["payload"] for env in chain]
    return {
        "verified": True,
        "reason": "",
        "delegate": payload["delegatee"],
        "delegator": payload["issuer"],
        "root_principal": payloads[0]["issuer"],
        "delegation_root_id": payloads[0]["root_id"],
        "delegated_tools": sorted(set(tools)),
        "delegated_resources": [resource],
        "audience": audience,
        "not_before": max(int(p["not_before"]) for p in payloads),
        "expires_at": min(int(p["expires_at"]) for p in payloads),
        "delegation_digests": [delegation_digest(env) for env in chain],
        "hops": len(chain),
        "verified_at": int(current.timestamp()),
    }


def to_cerbos_request(claims: Mapping[str, Any], *, tool: str, server: str,
                      request_id: str | None = None, caller_bound: bool = False) -> dict[str, Any]:
    """Build a Cerbos ``CheckResources`` request from verified claims.

    ``caller_bound`` is sent as true only when the caller passed ``verify_caller``.
    """
    verified = claims.get("verified") is True
    principal_attr: dict[str, Any] = {
        "adae_verified": verified,
        "caller_bound": verified and caller_bound is True,
        "delegated_tools": list(claims.get("delegated_tools") or []) if verified else [],
    }
    if verified:
        principal_attr.update({
            "delegator": claims["delegator"],
            "root_principal": claims["root_principal"],
            "delegation_root_id": claims["delegation_root_id"],
            "delegated_resources": list(claims["delegated_resources"]),
            "audience": claims["audience"],
            "delegation_not_before": _rfc3339(claims["not_before"]),
            "delegation_expires_at": _rfc3339(claims["expires_at"]),
            "delegation_digests": list(claims["delegation_digests"]),
        })
    return {
        "requestId": request_id or f"adae-{uuid.uuid4()}",
        "principal": {
            "id": claims["delegate"] if verified else "adae:unverified",
            "roles": [PRINCIPAL_ROLE],
            "attr": principal_attr,
        },
        "resources": [{
            "actions": [CERBOS_ACTION],
            "resource": {"kind": RESOURCE_KIND, "id": tool, "attr": {"tool": tool, "server": server}},
        }],
    }


def http_transport(pdp_url: str, timeout: float = 5.0) -> Transport:
    """Return a transport that POSTs to a Cerbos PDP HTTP API."""
    def send(path: str, body: Mapping[str, Any]) -> Mapping[str, Any]:
        req = urllib.request.Request(
            pdp_url.rstrip("/") + path, data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    return send


def cerbos_effect(answer: Mapping[str, Any], tool: str) -> str:
    """Read the effect for ``call`` on ``tool``. Anything unexpected is a deny."""
    results = answer.get("results") if isinstance(answer, Mapping) else None
    if not isinstance(results, list) or len(results) != 1:
        return "EFFECT_DENY"
    result = results[0]
    if not isinstance(result, Mapping) or (result.get("resource") or {}).get("id") != tool:
        return "EFFECT_DENY"
    effect = (result.get("actions") or {}).get(CERBOS_ACTION)
    return "EFFECT_ALLOW" if effect == "EFFECT_ALLOW" else "EFFECT_DENY"


def decide(chain: Sequence[Mapping[str, Any]], *, tool: str, transport: Transport,
           trusted_root_keys: Mapping[str, Mapping[str, Any]], root_issuer: str,
           audience: str, resource: str, proof: str | None, tenant_id: str,
           arguments: Mapping[str, Any] | None = None, pop_audience: str | None = None,
           replay_guard: ReplayGuard | None = None, now: datetime | None = None) -> dict[str, Any]:
    """Verify the chain and the caller PoP, map and ask Cerbos. Returns ``{"decision", "reason_code", ...}``."""
    current = now or datetime.now(UTC)
    claims = verify_evidence(chain, trusted_root_keys=trusted_root_keys, root_issuer=root_issuer,
                             audience=audience, resource=resource, now=current)
    if not claims["verified"]:
        return {"decision": "deny", "reason_code": "EVIDENCE_NOT_VERIFIED", "detail": claims["reason"]}
    caller = verify_caller(proof, chain, tool=tool, arguments=arguments, tenant_id=tenant_id,
                           pop_audience=pop_audience or audience, audience=audience, resource=resource,
                           replay_guard=replay_guard or _DEFAULT_REPLAY_GUARD, now=current)
    if not caller["caller_bound"]:
        return {"decision": "deny", "reason_code": caller["reason_code"], "detail": caller["detail"]}
    request = to_cerbos_request(claims, tool=tool, server=resource, caller_bound=True)
    try:
        answer = transport("/api/check/resources", request)
    except (OSError, urllib.error.URLError, ValueError) as exc:
        return {"decision": "deny", "reason_code": "PDP_UNAVAILABLE", "detail": str(exc)}
    effect = cerbos_effect(answer, tool)
    return {
        "decision": "allow" if effect == "EFFECT_ALLOW" else "deny",
        "reason_code": "CERBOS_ALLOW" if effect == "EFFECT_ALLOW" else "CERBOS_DENY",
        "request_id": request["requestId"],
        "principal": request["principal"]["id"],
    }


def _demo_chain(now: datetime) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build an ephemeral two-hop chain: org:example -> agent:a -> agent:b."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ada_ledger.delegation import sign_delegation
    from ada_ledger.signing import LocalEd25519Signer

    root, agent_a, agent_b = (Ed25519PrivateKey.generate() for _ in range(3))
    jwk = {name: LocalEd25519Signer(name, key).public_jwk()
           for name, key in (("root-key", root), ("agent-a-key", agent_a), ("agent-b-key", agent_b))}
    base = {
        "version": "adae-delegation/1", "root_id": "demo-root", "audience": ["adae://cerbos-demo"],
        "resources": ["mcp://github"], "not_before": int(now.timestamp()) - 60,
        "expires_at": int(now.timestamp()) + 900, "max_hops": 2, "max_calls": 10,
        "max_spend_minor": 0, "currency": "USD",
    }
    hop0 = sign_delegation({**base, "id": "d0", "parent_digest": None, "hop": 0, "issuer": "org:example",
                            "issuer_key_id": "root-key", "delegatee": "agent:a",
                            "delegatee_signing_key": jwk["agent-a-key"],
                            "actions": ["mcp.tools.call:create_issue", "mcp.tools.call:list_issues"]}, root)
    hop1 = sign_delegation({**base, "id": "d1", "parent_digest": delegation_digest(hop0), "hop": 1,
                            "issuer": "agent:a", "issuer_key_id": "agent-a-key", "delegatee": "agent:b",
                            "delegatee_signing_key": jwk["agent-b-key"],
                            "actions": ["mcp.tools.call:create_issue"]}, agent_a)
    return [hop0, hop1], {"root-key": jwk["root-key"]}, LocalEd25519Signer("agent-b-key", agent_b)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pdp", default="http://localhost:3592", help="Cerbos PDP HTTP base URL")
    parser.add_argument("--demo", action="store_true", help="build an ephemeral chain and check two tools")
    parser.add_argument("--config", type=Path, help="JSON with trusted_root_keys, root_issuer, audience, resource")
    parser.add_argument("--chain", type=Path, help="JSON file holding the delegation chain (list of envelopes)")
    parser.add_argument("--tool", help="MCP tool name to check")
    parser.add_argument("--proof", type=Path, help="file holding the adae-delegatee-pop/1 compact JWS")
    parser.add_argument("--arguments", type=Path, help="JSON file holding the tool arguments the proof covers")
    args = parser.parse_args()
    transport = http_transport(args.pdp)
    if args.demo:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from ada_ledger.binding import create_delegatee_proof
        from ada_ledger.signing import LocalEd25519Signer

        now = datetime.now(UTC)
        chain, roots, agent_b = _demo_chain(now)
        demo = {"trusted_root_keys": roots, "root_issuer": "org:example", "audience": "adae://cerbos-demo",
                "resource": "mcp://github", "tenant_id": "tenant-demo"}
        arguments = {"title": "demo"}
        digests = [delegation_digest(env) for env in chain]

        def proof_for(tool: str, signer: Any = agent_b) -> str:
            return create_delegatee_proof(
                signer=signer, audience=demo["audience"], tenant_id=demo["tenant_id"],
                action=tool_call_action(tool, arguments, audience=demo["audience"], resource=demo["resource"]),
                chain_digests=digests, now=now)

        replayed = proof_for("create_issue")
        cases = [
            ("create_issue", "valid proof", proof_for("create_issue")),
            ("list_issues", "valid proof", proof_for("list_issues")),
            ("delete_repository", "valid proof", proof_for("delete_repository")),
            ("create_issue", "missing proof", None),
            ("create_issue", "wrong key", proof_for(
                "create_issue", LocalEd25519Signer("agent-b-key", Ed25519PrivateKey.generate()))),
            ("create_issue", "first use", replayed),
            ("create_issue", "replayed proof", replayed),
        ]
        guard = ReplayGuard()
        for tool, case, proof in cases:
            result = decide(chain, tool=tool, transport=transport, proof=proof, arguments=arguments,
                            replay_guard=guard, now=now, **demo)
            print(json.dumps({"tool": tool, "case": case, **result}))
        return
    if not (args.config and args.chain and args.tool):
        parser.error("use --demo or give --config, --chain, --tool and --proof")
    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    chain = json.loads(args.chain.read_text(encoding="utf-8"))
    proof = args.proof.read_text(encoding="utf-8").strip() if args.proof else None
    arguments = json.loads(args.arguments.read_text(encoding="utf-8")) if args.arguments else {}
    print(json.dumps(decide(chain, tool=args.tool, transport=transport,
                            trusted_root_keys=cfg["trusted_root_keys"], root_issuer=cfg["root_issuer"],
                            audience=cfg["audience"], resource=cfg["resource"], proof=proof,
                            arguments=arguments, tenant_id=cfg["tenant_id"],
                            pop_audience=cfg.get("pop_audience"))))


if __name__ == "__main__":
    main()
