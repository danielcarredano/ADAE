"""The Cerbos example verifies the chain and the delegatee PoP and fails closed. No network or Cerbos needed."""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.binding import create_delegatee_proof
from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.signing import LocalEd25519Signer

EXAMPLE_DIR = Path(__file__).resolve().parents[1] / "examples/cerbos_delegation"
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
AUDIENCE = "adae://cerbos-gateway"
RESOURCE = "mcp://github"
TENANT = "tenant-example"
ARGS = {"title": "t"}


def _load():
    spec = importlib.util.spec_from_file_location("adae_cerbos_example", EXAMPLE_DIR / "cerbos_input.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


EX = _load()


def _jwk(key, kid):
    return LocalEd25519Signer(kid, key).public_jwk()


def _payload(**overrides):
    base = {
        "version": "adae-delegation/1", "root_id": "root-1", "audience": [AUDIENCE],
        "actions": ["mcp.tools.call:create_issue", "mcp.tools.call:list_issues"], "resources": [RESOURCE],
        "not_before": int(NOW.timestamp()) - 60, "expires_at": int(NOW.timestamp()) + 3600,
        "max_hops": 2, "max_calls": 10, "max_spend_minor": 0, "currency": "USD",
    }
    base.update(overrides)
    return base


def _chain(child_actions=("mcp.tools.call:create_issue",), child_expires=None):
    root, agent_a, agent_b = (Ed25519PrivateKey.generate() for _ in range(3))
    hop0 = sign_delegation(_payload(
        id="d0", parent_digest=None, hop=0, issuer="org:example", issuer_key_id="root-key",
        delegatee="agent:a", delegatee_signing_key=_jwk(agent_a, "agent-a-key")), root)
    hop1 = sign_delegation(_payload(
        id="d1", parent_digest=delegation_digest(hop0), hop=1, issuer="agent:a",
        issuer_key_id="agent-a-key", delegatee="agent:b", delegatee_signing_key=_jwk(agent_b, "agent-b-key"),
        actions=list(child_actions),
        expires_at=child_expires or int(NOW.timestamp()) + 1800), agent_a)
    _SIGNERS[id(hop1)] = {"agent-a-key": LocalEd25519Signer("agent-a-key", agent_a),
                          "agent-b-key": LocalEd25519Signer("agent-b-key", agent_b)}
    return [hop0, hop1], {"root-key": _jwk(root, "root-key")}


_SIGNERS: dict = {}


def _proof(chain, signer=None, *, tool="create_issue", arguments=ARGS, now=NOW):
    signer = signer or _SIGNERS[id(chain[-1])]["agent-b-key"]
    return create_delegatee_proof(
        signer=signer, audience=AUDIENCE, tenant_id=TENANT,
        action=EX.tool_call_action(tool, arguments, audience=AUDIENCE, resource=RESOURCE),
        chain_digests=[delegation_digest(env) for env in chain], now=now)


def _verify(chain, roots, now=NOW):
    return EX.verify_evidence(chain, trusted_root_keys=roots, root_issuer="org:example",
                              audience=AUDIENCE, resource=RESOURCE, now=now)


class FakePdp:
    """Records requests and answers like Cerbos with a fixed effect."""

    def __init__(self, effect="EFFECT_ALLOW", error=None):
        self.effect, self.error, self.requests = effect, error, []

    def __call__(self, path, body):
        self.requests.append((path, body))
        if self.error:
            raise self.error
        res = body["resources"][0]["resource"]
        return {"requestId": body["requestId"],
                "results": [{"resource": {"id": res["id"], "kind": res["kind"]},
                             "actions": {"call": self.effect}}]}


_UNSET = object()


def _decide(chain, roots, tool, pdp, now=NOW, proof=_UNSET, guard=None, arguments=ARGS):
    if proof is _UNSET:
        proof = _proof(chain, tool=tool, now=now)
    return EX.decide(chain, tool=tool, transport=pdp, trusted_root_keys=roots, root_issuer="org:example",
                     audience=AUDIENCE, resource=RESOURCE, proof=proof, tenant_id=TENANT,
                     arguments=arguments, replay_guard=guard or EX.ReplayGuard(), now=now)


def test_verified_claims_map_to_cerbos_principal_and_resource():
    chain, roots = _chain()
    claims = _verify(chain, roots)
    assert claims["verified"] is True
    assert claims["delegate"] == "agent:b" and claims["delegator"] == "agent:a"
    assert claims["root_principal"] == "org:example"
    assert claims["delegated_tools"] == ["create_issue"]
    assert claims["expires_at"] == int(NOW.timestamp()) + 1800

    request = EX.to_cerbos_request(claims, tool="create_issue", server=RESOURCE, request_id="r1",
                                   caller_bound=True)
    principal = request["principal"]
    assert principal["id"] == "agent:b" and principal["roles"] == ["adae_delegate"]
    attr = principal["attr"]
    assert attr["adae_verified"] is True and attr["caller_bound"] is True
    unbound = EX.to_cerbos_request(claims, tool="create_issue", server=RESOURCE, request_id="r2")
    assert unbound["principal"]["attr"]["caller_bound"] is False
    assert attr["delegator"] == "agent:a" and attr["root_principal"] == "org:example"
    assert attr["delegated_tools"] == ["create_issue"]
    assert attr["delegated_resources"] == [RESOURCE]
    assert attr["delegation_expires_at"] == "2026-12-16T12:30:00Z"
    assert attr["delegation_digests"] == [delegation_digest(env) for env in chain]
    entry = request["resources"][0]
    assert entry["actions"] == ["call"]
    assert entry["resource"] == {"kind": "mcp_tool", "id": "create_issue",
                                 "attr": {"tool": "create_issue", "server": RESOURCE}}


def test_in_scope_tool_is_allowed_when_cerbos_allows():
    chain, roots = _chain()
    pdp = FakePdp("EFFECT_ALLOW")
    result = _decide(chain, roots, "create_issue", pdp)
    assert result["decision"] == "allow" and result["reason_code"] == "CERBOS_ALLOW"
    path, body = pdp.requests[0]
    assert path == "/api/check/resources" and body["principal"]["attr"]["adae_verified"] is True
    assert body["principal"]["attr"]["caller_bound"] is True


def test_missing_pop_is_denied_locally_and_cerbos_is_not_called():
    chain, roots = _chain()
    pdp = FakePdp("EFFECT_ALLOW")
    result = _decide(chain, roots, "create_issue", pdp, proof=None)
    assert result == {"decision": "deny", "reason_code": "MISSING_DELEGATEE_PROOF", "detail": ""}
    assert pdp.requests == []


def test_pop_by_wrong_key_is_denied_locally():
    chain, roots = _chain()
    pdp = FakePdp("EFFECT_ALLOW")
    impostor = LocalEd25519Signer.generate("agent-b-key")
    result = _decide(chain, roots, "create_issue", pdp, proof=_proof(chain, impostor))
    assert result["reason_code"] == "DELEGATEE_PROOF_INVALID"
    assert result["detail"] == "delegatee proof signature did not verify"
    intermediate = _SIGNERS[id(chain[-1])]["agent-a-key"]
    assert _decide(chain, roots, "create_issue", pdp, proof=_proof(chain, intermediate))["decision"] == "deny"
    assert pdp.requests == []


def test_pop_for_other_tool_or_arguments_is_denied_locally():
    chain, roots = _chain()
    pdp = FakePdp("EFFECT_ALLOW")
    other_args = _decide(chain, roots, "create_issue", pdp, proof=_proof(chain, arguments={"title": "x"}))
    assert other_args["reason_code"] == "DELEGATEE_PROOF_INVALID" and "exact request" in other_args["detail"]
    other_tool = _decide(chain, roots, "create_issue", pdp, proof=_proof(chain, tool="list_issues"))
    assert other_tool["reason_code"] == "DELEGATEE_PROOF_INVALID"
    assert _decide(chain, roots, "create_issue", pdp, proof="x.y.z")["reason_code"] == "DELEGATEE_PROOF_INVALID"
    assert pdp.requests == []


def test_replayed_pop_is_denied_locally():
    chain, roots = _chain()
    pdp = FakePdp("EFFECT_ALLOW")
    guard = EX.ReplayGuard()
    proof = _proof(chain)
    assert _decide(chain, roots, "create_issue", pdp, proof=proof, guard=guard)["decision"] == "allow"
    again = _decide(chain, roots, "create_issue", pdp, proof=proof, guard=guard, now=NOW + timedelta(seconds=5))
    assert again == {"decision": "deny", "reason_code": "DELEGATEE_PROOF_REPLAYED", "detail": ""}
    assert len(pdp.requests) == 1


def test_stale_or_future_pop_is_denied_locally():
    chain, roots = _chain()
    pdp = FakePdp("EFFECT_ALLOW")
    stale = _decide(chain, roots, "create_issue", pdp, proof=_proof(chain, now=NOW - timedelta(seconds=120)))
    assert stale["reason_code"] == "DELEGATEE_PROOF_INVALID" and "expired or not yet valid" in stale["detail"]
    future = _decide(chain, roots, "create_issue", pdp, proof=_proof(chain, now=NOW + timedelta(seconds=60)))
    assert future["reason_code"] == "DELEGATEE_PROOF_INVALID"
    assert pdp.requests == []


def test_out_of_scope_tool_is_not_in_verified_scope_and_cerbos_deny_is_honored():
    chain, roots = _chain()
    claims = _verify(chain, roots)
    # list_issues is granted at hop 0 but not delegated on to agent:b.
    assert "list_issues" not in claims["delegated_tools"]
    assert "delete_repository" not in claims["delegated_tools"]
    pdp = FakePdp("EFFECT_DENY")
    assert _decide(chain, roots, "delete_repository", pdp)["decision"] == "deny"


def test_widened_child_scope_is_not_verified_and_cerbos_is_not_called():
    chain, roots = _chain(child_actions=("mcp.tools.call:create_issue", "mcp.tools.call:delete_repository"))
    claims = _verify(chain, roots)
    assert claims["verified"] is False and claims["delegated_tools"] == []
    assert "escalate" in claims["reason"]
    pdp = FakePdp("EFFECT_ALLOW")
    result = _decide(chain, roots, "create_issue", pdp)
    assert result == {"decision": "deny", "reason_code": "EVIDENCE_NOT_VERIFIED", "detail": claims["reason"]}
    assert pdp.requests == []


def test_untrusted_root_tampering_and_expiry_are_not_verified():
    chain, roots = _chain()
    _, other_roots = _chain()
    assert _verify(chain, other_roots)["verified"] is False

    tampered = [chain[0], {"payload": {**chain[1]["payload"], "delegatee": "agent:evil"},
                           "signature": chain[1]["signature"]}]
    assert _verify(tampered, roots)["verified"] is False

    assert _verify(chain, roots, now=NOW + timedelta(hours=2))["verified"] is False
    assert _verify([], roots)["verified"] is False


def test_unverified_claims_map_to_a_principal_cerbos_policy_denies():
    request = EX.to_cerbos_request({"verified": False, "delegated_tools": ["create_issue"]},
                                   tool="create_issue", server=RESOURCE)
    assert request["principal"]["id"] == "adae:unverified"
    assert request["principal"]["attr"] == {"adae_verified": False, "caller_bound": False, "delegated_tools": []}
    forced = EX.to_cerbos_request({"verified": False, "delegated_tools": []}, tool="create_issue",
                                  server=RESOURCE, caller_bound=True)
    assert forced["principal"]["attr"]["caller_bound"] is False


def test_pdp_errors_and_malformed_answers_fail_closed():
    chain, roots = _chain()
    assert _decide(chain, roots, "create_issue", FakePdp(error=OSError("refused")))["reason_code"] == "PDP_UNAVAILABLE"
    assert EX.cerbos_effect({}, "create_issue") == "EFFECT_DENY"
    assert EX.cerbos_effect({"results": [{"resource": {"id": "other"}, "actions": {"call": "EFFECT_ALLOW"}}]},
                            "create_issue") == "EFFECT_DENY"
    assert EX.cerbos_effect({"results": [{"resource": {"id": "create_issue"}, "actions": {"call": "allow"}}]},
                            "create_issue") == "EFFECT_DENY"


def test_sample_policy_states_the_required_conditions():
    text = (EXAMPLE_DIR / "policies/mcp_tool.yaml").read_text(encoding="utf-8")
    for needle in ("resource: mcp_tool", "- call", "effect: EFFECT_ALLOW", "- adae_delegate",
                   "P.attr.adae_verified == true", "P.attr.caller_bound == true", "R.id in P.attr.delegated_tools",
                   "R.attr.server in P.attr.delegated_resources",
                   "now() < timestamp(P.attr.delegation_expires_at)"):
        assert needle in text


@pytest.mark.skipif(shutil.which("cerbos") is None, reason="cerbos binary not on PATH")
def test_cerbos_policy_suite_passes_when_cerbos_is_installed():
    result = subprocess.run(["cerbos", "compile", str(EXAMPLE_DIR / "policies")],
                            capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
