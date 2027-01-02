"""The ContextForge example gates tool calls on ADAE evidence and fails closed.

The core check needs no ContextForge code and always runs. The plugin tests use
the real ``cpex`` package. They are skipped when ``cpex`` is not installed. The
``contextforge-example`` CI job installs the pinned lock and sets
``ADAE_REQUIRE_CPEX=1`` so that a missing ``cpex`` fails instead of skipping.
"""
from __future__ import annotations

import base64
import copy
import importlib.metadata
import importlib.util
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.argument_constraints import (
    argument_constraints_digest,
    sign_argument_constraints,
)
from ada_ledger.binding import create_delegatee_proof
from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.signing import LocalEd25519Signer

EXAMPLE_DIR = Path(__file__).resolve().parents[1] / "examples/contextforge_plugin"
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

import adae_tool_gate as gate

CPEX_PINNED = "0.1.4"
HAS_CPEX = importlib.util.find_spec("cpex") is not None
if os.environ.get("ADAE_REQUIRE_CPEX") == "1" and not HAS_CPEX:
    raise RuntimeError("ADAE_REQUIRE_CPEX=1 but cpex is not installed")
needs_cpex = pytest.mark.skipif(not HAS_CPEX, reason="cpex is not installed; the contextforge-example CI job runs these")

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
AUDIENCE = "adae://contextforge-gateway"
RESOURCE = "mcp://github"
TENANT = "tenant-example"
TOOL = "create_issue"
ARGS = {"repo": "example/app", "title": "t"}


def _jwk(key, kid):
    return LocalEd25519Signer(kid, key).public_jwk()


class World:
    """A two-hop chain org:example to agent:a to agent:b with argument constraints."""

    def __init__(self, now=NOW, *, root_actions=None, child_actions=None, child_expires=None,
                 child_repos=("example/app",)):
        self.now = now
        self.root, self.agent_a, self.agent_b = (Ed25519PrivateKey.generate() for _ in range(3))
        base = {
            "version": "adae-delegation/1", "root_id": "root-1", "audience": [AUDIENCE], "resources": [RESOURCE],
            "not_before": int(now.timestamp()) - 60, "expires_at": int(now.timestamp()) + 3600,
            "max_hops": 2, "max_calls": 10, "max_spend_minor": 0, "currency": "USD",
        }
        root_actions = root_actions or ["mcp.tools.call:create_issue", "mcp.tools.call:list_issues"]
        child_actions = child_actions or ["mcp.tools.call:create_issue"]
        self.hop0 = sign_delegation({
            **base, "id": "d0", "parent_digest": None, "hop": 0, "issuer": "org:example",
            "issuer_key_id": "root-key", "delegatee": "agent:a",
            "delegatee_signing_key": _jwk(self.agent_a, "agent-a-key"), "actions": root_actions}, self.root)
        self.hop1 = sign_delegation({
            **base, "id": "d1", "parent_digest": delegation_digest(self.hop0), "hop": 1, "issuer": "agent:a",
            "issuer_key_id": "agent-a-key", "delegatee": "agent:b",
            "delegatee_signing_key": _jwk(self.agent_b, "agent-b-key"), "actions": child_actions,
            "expires_at": child_expires or int(now.timestamp()) + 1800}, self.agent_a)
        self.chain = [self.hop0, self.hop1]
        self.roots = {"root-key": _jwk(self.root, "root-key")}
        wide = {"repo": {"constraint_type": "one_of", "values": ["example/app", "example/docs"]},
                "title": {"constraint_type": "wildcard"}}
        narrow = {"repo": {"constraint_type": "one_of", "values": list(child_repos)},
                  "title": {"constraint_type": "wildcard"}}
        self.side0 = sign_argument_constraints({
            "version": "adae-argument-constraints/1", "delegation_id": "d0",
            "delegation_digest": delegation_digest(self.hop0), "parent_digest": None, "hop": 0,
            "issuer": "org:example", "issuer_key_id": "root-key",
            "tools": {a: wide for a in root_actions}}, self.root)
        self.side1 = sign_argument_constraints({
            "version": "adae-argument-constraints/1", "delegation_id": "d1",
            "delegation_digest": delegation_digest(self.hop1),
            "parent_digest": argument_constraints_digest(self.side0), "hop": 1, "issuer": "agent:a",
            "issuer_key_id": "agent-a-key", "tools": {a: narrow for a in child_actions if a in root_actions}},
            self.agent_a)
        self.constraints = [self.side0, self.side1]
        self.config = gate.GateConfig.from_mapping({
            "trusted_root_keys": self.roots, "root_issuer": "org:example", "audience": AUDIENCE,
            "resource": RESOURCE, "tenant_id": TENANT})

    def proof(self, *, tool=TOOL, arguments=ARGS, signer=None, now=None):
        signer = signer or LocalEd25519Signer("agent-b-key", self.agent_b)
        return create_delegatee_proof(
            signer=signer, audience=AUDIENCE, tenant_id=TENANT,
            action=gate.tool_call_action(tool, arguments, audience=AUDIENCE, resource=RESOURCE),
            chain_digests=[delegation_digest(env) for env in self.chain], now=now or self.now)

    def headers(self, *, tool=TOOL, arguments=ARGS, chain=None, constraints="default", proof=None):
        constraints = self.constraints if constraints == "default" else constraints
        return gate.build_evidence_headers(chain or self.chain, proof or self.proof(tool=tool, arguments=arguments),
                                           constraints)

    def check(self, headers, *, tool=TOOL, arguments=ARGS, guard=None, now=None, config=None):
        return gate.check_tool_call(tool=tool, arguments=arguments, headers=headers, config=config or self.config,
                                    replay_guard=guard or gate.ReplayGuard(), now=now or self.now)


# Core check. No ContextForge code needed.

def test_allow_in_scope_tool_and_arguments():
    w = World()
    decision = w.check(w.headers())
    assert decision.allowed is True and decision.code == ""
    assert decision.claims["delegate"] == "agent:b" and decision.claims["root_principal"] == "org:example"
    assert decision.claims["action"] == "mcp.tools.call:create_issue"
    assert decision.claims["argument_constraints_checked"] is True
    assert decision.claims["expires_at"] == int(NOW.timestamp()) + 1800
    assert decision.claims["delegation_digests"] == [delegation_digest(e) for e in w.chain]


def test_header_names_are_case_insensitive():
    w = World()
    headers = {name.upper(): value for name, value in w.headers().items()}
    assert w.check(headers).allowed is True


def test_deny_tool_out_of_scope():
    w = World()
    decision = w.check(w.headers(tool="list_issues", arguments={}), tool="list_issues", arguments={})
    assert decision.allowed is False and decision.code == gate.TOOL_OUT_OF_SCOPE
    assert decision.reason == "Tool not in delegated scope"
    assert w.check(w.headers(tool="delete_repository"), tool="delete_repository").code == gate.TOOL_OUT_OF_SCOPE


def test_deny_child_that_widens_its_parent():
    w = World(root_actions=["mcp.tools.call:list_issues"],
              child_actions=["mcp.tools.call:list_issues", "mcp.tools.call:create_issue"])
    decision = w.check(w.headers(constraints=None))
    assert decision.code == gate.DELEGATION_INVALID


def test_deny_arguments_out_of_scope():
    w = World()
    other = {"repo": "example/docs", "title": "t"}
    decision = w.check(w.headers(arguments=other), arguments=other)
    assert decision.code == gate.ARGUMENTS_OUT_OF_SCOPE
    extra = {**ARGS, "labels": ["x"]}
    assert w.check(w.headers(arguments=extra), arguments=extra).code == gate.ARGUMENTS_OUT_OF_SCOPE


def test_deny_when_attestation_missing():
    w = World()
    assert w.check({}).code == gate.ATTESTATION_MISSING
    assert w.check(None).code == gate.ATTESTATION_MISSING
    only_proof = {gate.PROOF_HEADER: w.proof()}
    assert w.check(only_proof).code == gate.ATTESTATION_MISSING
    assert w.check({}).reason == "Delegation attestation missing"


def test_deny_when_proof_or_constraints_missing():
    w = World()
    headers = w.headers()
    del headers[gate.PROOF_HEADER]
    assert w.check(headers).code == gate.PROOF_MISSING
    assert w.check(w.headers(constraints=None)).code == gate.ARGUMENT_CONSTRAINTS_MISSING
    relaxed = gate.GateConfig.from_mapping({
        "trusted_root_keys": w.roots, "root_issuer": "org:example", "audience": AUDIENCE,
        "resource": RESOURCE, "tenant_id": TENANT, "require_argument_constraints": False})
    decision = w.check(w.headers(constraints=None), config=relaxed)
    assert decision.allowed is True and decision.claims["argument_constraints_checked"] is False


def test_deny_when_expired_or_not_yet_valid():
    w = World()
    late = NOW + timedelta(seconds=1801)
    decision = w.check(w.headers(proof=w.proof(now=late)), now=late)
    assert decision.code == gate.DELEGATION_EXPIRED
    early = NOW - timedelta(seconds=120)
    assert w.check(w.headers(proof=w.proof(now=early)), now=early).code == gate.DELEGATION_EXPIRED
    short = World(child_expires=int(NOW.timestamp()) - 1)
    assert short.check(short.headers()).code == gate.DELEGATION_EXPIRED


def test_deny_when_tampered():
    w = World()
    tampered = copy.deepcopy(w.chain)
    tampered[1]["payload"]["max_calls"] = 1000
    assert w.check(w.headers(chain=tampered)).code == gate.DELEGATION_INVALID
    forged = copy.deepcopy(w.chain)
    forged[0]["payload"]["actions"].append("mcp.tools.call:delete_repository")
    assert w.check(w.headers(chain=forged)).code == gate.DELEGATION_INVALID
    bad_side = copy.deepcopy(w.constraints)
    bad_side[1]["payload"]["tools"]["mcp.tools.call:create_issue"]["repo"]["values"].append("example/docs")
    assert w.check(w.headers(constraints=bad_side)).code == gate.ARGUMENTS_OUT_OF_SCOPE


def test_deny_untrusted_root():
    w, other = World(), World()
    assert w.check(w.headers(), config=other.config).code == gate.DELEGATION_INVALID


def test_deny_bad_proof():
    w = World()
    impostor = LocalEd25519Signer.generate("agent-b-key")
    assert w.check(w.headers(proof=w.proof(signer=impostor))).code == gate.PROOF_INVALID
    intermediate = LocalEd25519Signer("agent-a-key", w.agent_a)
    assert w.check(w.headers(proof=w.proof(signer=intermediate))).code == gate.PROOF_INVALID
    other = w.proof(arguments={"repo": "example/app", "title": "x"})
    assert w.check(w.headers(proof=other)).code == gate.PROOF_INVALID
    stale = w.proof(now=NOW - timedelta(seconds=120))
    assert w.check(w.headers(proof=stale)).code == gate.PROOF_INVALID
    assert w.check(w.headers(proof="x.y.z")).code == gate.PROOF_INVALID


def test_deny_replayed_proof():
    w = World()
    guard = gate.ReplayGuard()
    headers = w.headers()
    assert w.check(headers, guard=guard).allowed is True
    again = w.check(headers, guard=guard, now=NOW + timedelta(seconds=5))
    assert again.code == gate.PROOF_REPLAYED


@pytest.mark.parametrize("value", [
    "not base64!",
    base64.urlsafe_b64encode(b'[{"payload": {}}]').decode(),
    base64.urlsafe_b64encode(b"not json").rstrip(b"=").decode(),
    base64.urlsafe_b64encode(b"{}").rstrip(b"=").decode(),
    base64.urlsafe_b64encode(b"[]").rstrip(b"=").decode(),
    "A" * (gate.DEFAULT_MAX_HEADER_BYTES + 4),
])
def test_deny_malformed_attestation(value):
    w = World()
    headers = {**w.headers(), gate.DELEGATION_HEADER: value}
    assert w.check(headers).code == gate.ATTESTATION_MALFORMED


def test_deny_two_spellings_of_one_header():
    w = World()
    headers = w.headers()
    headers["X-ADAE-Delegation"] = headers[gate.DELEGATION_HEADER]
    assert w.check(headers).code == gate.ATTESTATION_MALFORMED


@pytest.mark.parametrize("change", [
    {"trusted_root_keys": {}},
    {"trusted_root_keys": {"root-key": {"kid": "other"}}},
    {"root_issuer": ""},
    {"audience": None},
    {"tenant_id": 3},
    {"require_argument_constraints": "yes"},
    {"max_header_bytes": 10},
])
def test_bad_config_is_rejected(change):
    w = World()
    raw = {"trusted_root_keys": w.roots, "root_issuer": "org:example", "audience": AUDIENCE,
           "resource": RESOURCE, "tenant_id": TENANT, **change}
    with pytest.raises(gate.GateConfigError):
        gate.GateConfig.from_mapping(raw)


# Plugin tests. These use the real cpex package.

def _plugin_module():
    import adae_contextforge_plugin

    return adae_contextforge_plugin


def _plugin(w, **config_overrides):
    from cpex.framework import PluginConfig

    mod = _plugin_module()
    config = PluginConfig(name="adae", kind="adae_contextforge_plugin.AdaeDelegationPlugin",
                          hooks=["tool_pre_invoke"], mode="enforce", capabilities=["read_headers"], config={
                              "trusted_root_keys": w.roots, "root_issuer": "org:example", "audience": AUDIENCE,
                              "resource": RESOURCE, "tenant_id": TENANT, **config_overrides})
    return mod.AdaeDelegationPlugin(config, clock=lambda: w.now)


def _call(plugin, tool, args, headers, *, legacy=False):
    import asyncio

    from cpex.framework import (
        GlobalContext,
        HttpHeaderPayload,
        PluginContext,
        ToolPreInvokePayload,
    )
    from cpex.framework.extensions.extensions import Extensions
    from cpex.framework.extensions.http import HttpExtension

    context = PluginContext(global_context=GlobalContext(request_id="r1"))
    if legacy:
        with pytest.warns(DeprecationWarning):
            payload = ToolPreInvokePayload(name=tool, args=args, headers=HttpHeaderPayload(headers))
        return asyncio.run(plugin.tool_pre_invoke(payload, context)), context
    payload = ToolPreInvokePayload(name=tool, args=args)
    ext = Extensions(http=HttpExtension(headers=headers))
    return asyncio.run(plugin.tool_pre_invoke(payload, context, ext)), context


@needs_cpex
def test_cpex_is_the_pinned_version():
    assert importlib.metadata.version("cpex") == CPEX_PINNED
    lock = (EXAMPLE_DIR / "requirements.txt").read_text(encoding="utf-8")
    assert f"\ncpex=={CPEX_PINNED} " in lock and "--hash=sha256:" in lock


@needs_cpex
def test_plugin_allows_in_scope_call():
    w = World()
    result, context = _call(_plugin(w), TOOL, ARGS, w.headers())
    assert result.continue_processing is True and result.violation is None
    assert result.metadata["adae"]["delegate"] == "agent:b"
    assert context.state["adae"]["action"] == "mcp.tools.call:create_issue"


@needs_cpex
@pytest.mark.parametrize(("label", "code"), [
    ("out_of_scope", gate.TOOL_OUT_OF_SCOPE),
    ("bad_arguments", gate.ARGUMENTS_OUT_OF_SCOPE),
    ("missing", gate.ATTESTATION_MISSING),
    ("expired", gate.DELEGATION_EXPIRED),
    ("tampered", gate.DELEGATION_INVALID),
])
def test_plugin_blocks_with_violation_code(label, code):
    from cpex.framework import PluginViolation

    w = World()
    tool, args, headers = TOOL, ARGS, w.headers()
    if label == "out_of_scope":
        tool, args, headers = "list_issues", {}, w.headers(tool="list_issues", arguments={})
    elif label == "bad_arguments":
        args = {"repo": "example/docs", "title": "t"}
        headers = w.headers(arguments=args)
    elif label == "missing":
        headers = {}
    elif label == "expired":
        w.now = NOW + timedelta(hours=2)
        headers = w.headers(proof=w.proof(now=w.now))
    elif label == "tampered":
        tampered = copy.deepcopy(w.chain)
        tampered[1]["payload"]["delegatee"] = "agent:mallory"
        headers = w.headers(chain=tampered)
    result, context = _call(_plugin(w), tool, args, headers)
    assert result.continue_processing is False
    assert isinstance(result.violation, PluginViolation)
    assert result.violation.code == code
    assert result.violation.reason == gate.REASONS[code]
    assert result.violation.http_status_code == 403
    assert result.violation.details == {"tool": tool, "adae_code": code}
    assert "adae" not in context.state


@needs_cpex
def test_plugin_reads_legacy_payload_headers():
    w = World()
    result, _ = _call(_plugin(w), TOOL, ARGS, w.headers(), legacy=True)
    assert result.continue_processing is True


@needs_cpex
def test_plugin_fails_closed_on_internal_error(monkeypatch):
    mod = _plugin_module()
    w = World()

    def boom(**_kwargs):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(mod, "check_tool_call", boom)
    result, _ = _call(_plugin(w), TOOL, ARGS, w.headers())
    assert result.continue_processing is False and result.violation.code == gate.INTERNAL_ERROR


@needs_cpex
def test_plugin_refuses_to_load_with_bad_config():
    w = World()
    with pytest.raises(gate.GateConfigError):
        _plugin(w, trusted_root_keys={})


def _manager_config(tmp_path, w, *, capabilities=True):
    import yaml

    sample = yaml.safe_load((EXAMPLE_DIR / "plugins/config.yaml").read_text(encoding="utf-8"))
    entry = sample["plugins"][0]
    entry["config"].update({"trusted_root_keys": w.roots, "audience": AUDIENCE, "resource": RESOURCE,
                            "tenant_id": TENANT})
    if not capabilities:
        entry.pop("capabilities")
    path = tmp_path / "config.yaml"
    path.write_text(json.dumps(sample), encoding="utf-8")
    return path


async def _invoke(path, tool, args, headers):
    from cpex.framework import (
        GlobalContext,
        PluginManager,
        ToolHookType,
        ToolPreInvokePayload,
    )
    from cpex.framework.extensions.extensions import Extensions
    from cpex.framework.extensions.http import HttpExtension

    PluginManager.reset()
    manager = PluginManager(str(path))
    await manager.initialize()
    try:
        result, _ = await manager.invoke_hook(
            ToolHookType.TOOL_PRE_INVOKE, ToolPreInvokePayload(name=tool, args=args),
            GlobalContext(request_id="r1"), extensions=Extensions(http=HttpExtension(headers=headers)))
        return manager, result
    finally:
        await manager.shutdown()
        PluginManager.reset()


@needs_cpex
async def test_sample_config_loads_in_plugin_manager_and_gates_calls(tmp_path):
    w = World(now=datetime.now(UTC))
    path = _manager_config(tmp_path, w)
    _, allowed = await _invoke(path, TOOL, ARGS, w.headers())
    assert allowed.continue_processing is True and allowed.violation is None
    _, blocked = await _invoke(path, TOOL, ARGS, {})
    assert blocked.continue_processing is False
    assert blocked.violation.code == gate.ATTESTATION_MISSING
    _, out = await _invoke(path, "list_issues", {}, w.headers(tool="list_issues", arguments={}))
    assert out.continue_processing is False and out.violation.code == gate.TOOL_OUT_OF_SCOPE


@needs_cpex
async def test_without_read_headers_capability_the_plugin_sees_no_evidence(tmp_path):
    w = World(now=datetime.now(UTC))
    path = _manager_config(tmp_path, w, capabilities=False)
    _, result = await _invoke(path, TOOL, ARGS, w.headers())
    assert result.continue_processing is False
    assert result.violation.code == gate.ATTESTATION_MISSING
