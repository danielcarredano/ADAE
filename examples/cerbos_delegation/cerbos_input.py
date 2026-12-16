"""Proof of concept: signed ADAE delegation evidence as a Cerbos policy input.

Test environments only. ADAE is alpha and has no independent audit.

Flow:

1. Verify an ADAE delegation chain with ``ada_ledger.delegation.verify_delegation_chain``
   against trusted root keys, the root issuer, the audience and the resource.
2. Map the verified claims into a Cerbos ``CheckResources`` request. The leaf
   delegatee becomes the principal. Its delegator, root principal, delegated
   tools, resources and expiry become principal attributes. The tool becomes an
   ``mcp_tool`` resource and the action is ``call``.
3. Send the request to a Cerbos PDP. The sample policy in ``policies/`` allows
   ``call`` only when the evidence is marked verified, the tool is in the
   verified delegated scope, the server is a delegated resource and the
   delegation has not expired.

Fail closed: unverified evidence is denied here without calling Cerbos, and any
transport error or unexpected answer from Cerbos is a deny.

What this does not do: revocation checks, nonce or call-count enforcement, or
binding the leaf delegatee to the authenticated caller. See README.md.

Run a self-contained demo against a local PDP:
``python cerbos_input.py --demo --pdp http://localhost:3592``
"""
from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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
                      request_id: str | None = None) -> dict[str, Any]:
    """Build a Cerbos ``CheckResources`` request from verified claims."""
    verified = claims.get("verified") is True
    principal_attr: dict[str, Any] = {
        "adae_verified": verified,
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
           audience: str, resource: str, now: datetime | None = None) -> dict[str, Any]:
    """Verify, map and ask Cerbos. Returns ``{"decision", "reason_code", ...}``."""
    claims = verify_evidence(chain, trusted_root_keys=trusted_root_keys, root_issuer=root_issuer,
                             audience=audience, resource=resource, now=now)
    if not claims["verified"]:
        return {"decision": "deny", "reason_code": "EVIDENCE_NOT_VERIFIED", "detail": claims["reason"]}
    request = to_cerbos_request(claims, tool=tool, server=resource)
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
    return [hop0, hop1], {"root-key": jwk["root-key"]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pdp", default="http://localhost:3592", help="Cerbos PDP HTTP base URL")
    parser.add_argument("--demo", action="store_true", help="build an ephemeral chain and check two tools")
    parser.add_argument("--config", type=Path, help="JSON with trusted_root_keys, root_issuer, audience, resource")
    parser.add_argument("--chain", type=Path, help="JSON file holding the delegation chain (list of envelopes)")
    parser.add_argument("--tool", help="MCP tool name to check")
    args = parser.parse_args()
    transport = http_transport(args.pdp)
    if args.demo:
        now = datetime.now(UTC)
        chain, roots = _demo_chain(now)
        for tool in ("create_issue", "list_issues", "delete_repository"):
            result = decide(chain, tool=tool, transport=transport, trusted_root_keys=roots,
                            root_issuer="org:example", audience="adae://cerbos-demo",
                            resource="mcp://github", now=now)
            print(json.dumps({"tool": tool, **result}))
        return
    if not (args.config and args.chain and args.tool):
        parser.error("use --demo or give --config, --chain and --tool")
    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    chain = json.loads(args.chain.read_text(encoding="utf-8"))
    print(json.dumps(decide(chain, tool=args.tool, transport=transport,
                            trusted_root_keys=cfg["trusted_root_keys"], root_issuer=cfg["root_issuer"],
                            audience=cfg["audience"], resource=cfg["resource"])))


if __name__ == "__main__":
    main()
