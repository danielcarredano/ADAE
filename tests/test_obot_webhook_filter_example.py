"""The Obot webhook filter proof of concept accepts a valid chain and rejects the rest."""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.receipts import verify_jws
from ada_ledger.signing import LocalEd25519Signer

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/obot_webhook_filter/filter.py"
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
SECRET = "test-secret"
AUDIENCE = "adae://obot-gateway"
RESOURCE = "mcp://github"


def _load():
    spec = importlib.util.spec_from_file_location("adae_obot_filter_example", EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _jwk(key, kid):
    return LocalEd25519Signer(kid, key).public_jwk()


def _payload(**overrides):
    base = {
        "version": "adae-delegation/1", "root_id": "root-1", "audience": [AUDIENCE],
        "actions": ["mcp.tools.call:create_issue"], "resources": [RESOURCE],
        "not_before": int(NOW.timestamp()) - 60, "expires_at": int(NOW.timestamp()) + 3600,
        "max_hops": 2, "max_calls": 10, "max_spend_minor": 0, "currency": "USD",
    }
    base.update(overrides)
    return base


def _chain(child_actions=None):
    root, agent_a, agent_b = (Ed25519PrivateKey.generate() for _ in range(3))
    root_jwk, a_jwk, b_jwk = _jwk(root, "root-key"), _jwk(agent_a, "agent-a-key"), _jwk(agent_b, "agent-b-key")
    hop0 = sign_delegation(_payload(
        id="d0", parent_digest=None, hop=0, issuer="org:example", issuer_key_id="root-key",
        delegatee="agent:a", delegatee_signing_key=a_jwk), root)
    hop1 = sign_delegation(_payload(
        id="d1", parent_digest=delegation_digest(hop0), hop=1, issuer="agent:a",
        issuer_key_id="agent-a-key", delegatee="agent:b", delegatee_signing_key=b_jwk,
        actions=child_actions or ["mcp.tools.call:create_issue"]), agent_a)
    return [hop0, hop1], {"root-key": root_jwk}


def _filter(tmp_path, roots):
    module = _load()
    signer = LocalEd25519Signer.generate("record-key")
    flt = module.DelegationFilter(
        secret=SECRET, trusted_root_keys=roots, root_issuer="org:example", audience=AUDIENCE,
        resource=RESOURCE, signer=signer, record_path=tmp_path / "decisions.jsonl")
    return flt, signer


def _body(chain, tool="create_issue"):
    params = {"name": tool, "arguments": {"title": "t"}}
    if chain is not None:
        params["_meta"] = {"adae/delegation_chain": chain}
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}).encode()


def _sig(body):
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def test_valid_two_hop_chain_is_accepted_and_recorded(tmp_path):
    chain, roots = _chain()
    flt, signer = _filter(tmp_path, roots)
    body = _body(chain)
    status, answer = flt.decide(body, _sig(body), now=NOW)
    assert status == 200 and answer["reason_code"] == "DELEGATION_VERIFIED"
    line = json.loads((tmp_path / "decisions.jsonl").read_text().splitlines()[-1])
    record = verify_jws(line["jws"], signer.public_jwk(), "adae-obot-filter-decision+jws")
    assert record["record_id"] == answer["record_id"] and record["decision"] == "allow"
    assert len(record["delegation_digests"]) == 2


def test_tool_outside_delegated_scope_is_rejected(tmp_path):
    chain, roots = _chain()
    flt, _ = _filter(tmp_path, roots)
    body = _body(chain, tool="delete_repository")
    status, answer = flt.decide(body, _sig(body), now=NOW)
    assert status == 403 and answer["decision"] == "deny"
    assert answer["reason_code"].startswith("DELEGATION_CHECK_FAILED")


def test_child_that_widens_parent_scope_is_rejected(tmp_path):
    chain, roots = _chain(child_actions=["mcp.tools.call:create_issue", "mcp.tools.call:delete_repository"])
    flt, _ = _filter(tmp_path, roots)
    body = _body(chain)
    status, answer = flt.decide(body, _sig(body), now=NOW)
    assert status == 403 and "escalate" in answer["reason_code"]


def test_missing_chain_and_bad_signature_are_rejected(tmp_path):
    chain, roots = _chain()
    flt, _ = _filter(tmp_path, roots)
    body = _body(None)
    assert flt.decide(body, _sig(body), now=NOW)[1]["reason_code"] == "MISSING_DELEGATION_CHAIN"
    body = _body(chain)
    assert flt.decide(body, "sha256=00", now=NOW)[0] == 401


def test_non_tool_messages_pass_through(tmp_path):
    _, roots = _chain()
    flt, _ = _filter(tmp_path, roots)
    body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode()
    assert flt.decide(body, _sig(body), now=NOW)[0] == 200
