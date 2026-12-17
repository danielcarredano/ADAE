"""The Obot webhook filter proof of concept accepts a valid chain with a valid PoP and rejects the rest."""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.binding import create_delegatee_proof
from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.receipts import verify_jws
from ada_ledger.signing import LocalEd25519Signer

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/obot_webhook_filter/filter.py"
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
SECRET = "test-secret"
AUDIENCE = "adae://obot-gateway"
RESOURCE = "mcp://github"
TENANT = "tenant-example"
ARGS = {"title": "t"}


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
    signers = {"agent-a-key": LocalEd25519Signer("agent-a-key", agent_a),
               "agent-b-key": LocalEd25519Signer("agent-b-key", agent_b)}
    return [hop0, hop1], {"root-key": root_jwk}, signers


def _proof(chain, signer, *, tool="create_issue", arguments=ARGS, now=NOW, nonce=None, tenant=TENANT):
    module = _load()
    return create_delegatee_proof(
        signer=signer, audience=AUDIENCE, tenant_id=tenant,
        action=module.tool_call_action(tool, arguments, audience=AUDIENCE, resource=RESOURCE),
        chain_digests=[delegation_digest(env) for env in chain], now=now, nonce=nonce)


def _filter(tmp_path, roots):
    module = _load()
    signer = LocalEd25519Signer.generate("record-key")
    flt = module.DelegationFilter(
        secret=SECRET, trusted_root_keys=roots, root_issuer="org:example", audience=AUDIENCE,
        resource=RESOURCE, signer=signer, record_path=tmp_path / "decisions.jsonl", tenant_id=TENANT)
    return flt, signer


def _body(chain, tool="create_issue", proof=None, arguments=ARGS):
    params = {"name": tool, "arguments": arguments}
    meta = {}
    if chain is not None:
        meta["adae/delegation_chain"] = chain
    if proof is not None:
        meta["adae/delegatee_proof"] = proof
    if meta:
        params["_meta"] = meta
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}).encode()


def _sig(body):
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def _decide(flt, body, now=NOW):
    return flt.decide(body, _sig(body), now=now)


def test_valid_chain_and_pop_are_accepted_and_recorded(tmp_path):
    chain, roots, signers = _chain()
    flt, signer = _filter(tmp_path, roots)
    proof = _proof(chain, signers["agent-b-key"])
    status, answer = _decide(flt, _body(chain, proof=proof))
    assert status == 200 and answer["reason_code"] == "DELEGATION_AND_POP_VERIFIED"
    line = json.loads((tmp_path / "decisions.jsonl").read_text().splitlines()[-1])
    record = verify_jws(line["jws"], signer.public_jwk(), "adae-obot-filter-decision+jws")
    assert record["record_id"] == answer["record_id"] and record["decision"] == "allow"
    assert record["profile"] == "adae-obot-filter-decision/1"
    assert len(record["delegation_digests"]) == 2
    assert record["pop_jti"] and record["delegatee_key_thumbprint"]


def test_missing_pop_is_denied_with_a_signed_record(tmp_path):
    chain, roots, _ = _chain()
    flt, signer = _filter(tmp_path, roots)
    status, answer = _decide(flt, _body(chain))
    assert status == 403 and answer["reason_code"] == "MISSING_DELEGATEE_PROOF"
    line = json.loads((tmp_path / "decisions.jsonl").read_text().splitlines()[-1])
    record = verify_jws(line["jws"], signer.public_jwk(), "adae-obot-filter-decision+jws")
    assert record["decision"] == "deny" and record["reason_code"] == "MISSING_DELEGATEE_PROOF"


def test_pop_signed_by_wrong_key_is_denied(tmp_path):
    chain, roots, signers = _chain()
    flt, _ = _filter(tmp_path, roots)
    # Same kid as the last delegatee but a different private key.
    impostor = LocalEd25519Signer.generate("agent-b-key")
    status, answer = _decide(flt, _body(chain, proof=_proof(chain, impostor)))
    assert status == 403 and answer["reason_code"] == "DELEGATEE_PROOF_INVALID: delegatee proof signature did not verify"
    # The intermediate delegatee key is not the last delegatee key.
    status, answer = _decide(flt, _body(chain, proof=_proof(chain, signers["agent-a-key"])))
    assert status == 403 and answer["reason_code"].startswith("DELEGATEE_PROOF_INVALID")


def test_pop_for_other_arguments_tool_or_tenant_is_denied(tmp_path):
    chain, roots, signers = _chain()
    flt, _ = _filter(tmp_path, roots)
    agent_b = signers["agent-b-key"]
    other_args = _proof(chain, agent_b, arguments={"title": "other"})
    status, answer = _decide(flt, _body(chain, proof=other_args))
    assert status == 403 and "exact request" in answer["reason_code"]
    other_tenant = _proof(chain, agent_b, tenant="tenant-other")
    status, answer = _decide(flt, _body(chain, proof=other_tenant))
    assert status == 403 and "tenant mismatch" in answer["reason_code"]
    assert _decide(flt, _body(chain, proof="not-a-jws"))[0] == 403


def test_replayed_pop_is_denied(tmp_path):
    chain, roots, signers = _chain()
    flt, _ = _filter(tmp_path, roots)
    body = _body(chain, proof=_proof(chain, signers["agent-b-key"]))
    assert _decide(flt, body)[0] == 200
    status, answer = _decide(flt, body, now=NOW + timedelta(seconds=5))
    assert status == 403 and answer["reason_code"] == "DELEGATEE_PROOF_REPLAYED"


def test_stale_or_future_pop_is_denied(tmp_path):
    chain, roots, signers = _chain()
    flt, _ = _filter(tmp_path, roots)
    stale = _proof(chain, signers["agent-b-key"], now=NOW - timedelta(seconds=120))
    status, answer = _decide(flt, _body(chain, proof=stale))
    assert status == 403 and "expired or not yet valid" in answer["reason_code"]
    future = _proof(chain, signers["agent-b-key"], now=NOW + timedelta(seconds=60))
    status, answer = _decide(flt, _body(chain, proof=future))
    assert status == 403 and "expired or not yet valid" in answer["reason_code"]


def test_tool_outside_delegated_scope_is_rejected(tmp_path):
    chain, roots, signers = _chain()
    flt, _ = _filter(tmp_path, roots)
    proof = _proof(chain, signers["agent-b-key"], tool="delete_repository")
    status, answer = _decide(flt, _body(chain, tool="delete_repository", proof=proof))
    assert status == 403 and answer["decision"] == "deny"
    assert answer["reason_code"].startswith("DELEGATION_CHECK_FAILED")


def test_child_that_widens_parent_scope_is_rejected(tmp_path):
    chain, roots, signers = _chain(child_actions=["mcp.tools.call:create_issue", "mcp.tools.call:delete_repository"])
    flt, _ = _filter(tmp_path, roots)
    status, answer = _decide(flt, _body(chain, proof=_proof(chain, signers["agent-b-key"])))
    assert status == 403 and "escalate" in answer["reason_code"]


def test_missing_chain_bad_arguments_and_bad_signature_are_rejected(tmp_path):
    chain, roots, signers = _chain()
    flt, _ = _filter(tmp_path, roots)
    assert _decide(flt, _body(None))[1]["reason_code"] == "MISSING_DELEGATION_CHAIN"
    assert _decide(flt, _body(chain, arguments=["x"]))[1]["reason_code"] == "MALFORMED_ARGUMENTS"
    body = _body(chain, proof=_proof(chain, signers["agent-b-key"]))
    assert flt.decide(body, "sha256=00", now=NOW)[0] == 401


def test_non_tool_messages_pass_through(tmp_path):
    _, roots, _ = _chain()
    flt, _ = _filter(tmp_path, roots)
    body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode()
    assert flt.decide(body, _sig(body), now=NOW)[0] == 200
