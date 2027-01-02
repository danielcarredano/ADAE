from __future__ import annotations

import base64
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    pattern_contains,
    pattern_matches,
    sign_delegation,
    verify_delegation_chain,
)

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
EXP = int(NOW.timestamp()) + 3600
ROOT = {"resources": ["calendar:interview/*"], "deny_resources": ["calendar:interview/executive/*"],
        "max_effect_class": "write_shared"}
CHILD = {"resources": ["calendar:interview/req-1042/*"], "deny_resources": ["calendar:interview/executive/*"],
         "max_effect_class": "write_shared"}


def jwk(key, kid):
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}


def payload(key, issuer, issuer_kid, delegatee, hop, parent_digest, scope, version="adae-delegation/2"):
    body = {
        "version": version, "id": f"node-{hop}", "root_id": "root-1",
        "parent_digest": parent_digest, "hop": hop, "issuer": issuer,
        "issuer_key_id": issuer_kid, "delegatee": delegatee, "audience": ["calendar-api"],
        "actions": ["calendar.write"], "not_before": int(NOW.timestamp()) - 100,
        "expires_at": EXP, "max_hops": 4, "max_calls": 10, "max_spend_minor": 0,
        "currency": "USD", "delegatee_signing_key": key,
    }
    body.update(scope)
    return body


def chain_of(root_scope, child_scope, child_version="adae-delegation/2"):
    root_key, a_key, b_key = (Ed25519PrivateKey.generate() for _ in range(3))
    root = sign_delegation(payload(jwk(a_key, "a-key"), "org:acme", "root-key", "agent:a", 0, None, root_scope), root_key)
    child = sign_delegation(payload(jwk(b_key, "b-key"), "agent:a", "a-key", "agent:b", 1,
                                    delegation_digest(root), child_scope, child_version), a_key)
    return [root, child], jwk(root_key, "root-key")


def verify(chain, root_jwk, resource="calendar:interview/req-1042/slot-3", effect="write_shared"):
    return verify_delegation_chain(
        chain, trusted_root_keys={"root-key": root_jwk}, expected_root_issuer="org:acme",
        expected_audience="calendar-api", required_action="calendar.write",
        required_resource=resource, required_effect_class=effect, now=NOW)


def test_pattern_grammar():
    assert pattern_matches("calendar:*", "calendar:interview/x")
    assert not pattern_matches("calendar:x", "calendar:xy")
    assert pattern_contains("calendar:*", "calendar:interview/*")
    assert pattern_contains("calendar:interview/*", "calendar:interview/req-1")
    assert not pattern_contains("calendar:interview/*", "calendar:*")
    assert not pattern_contains("calendar:interview/req-1", "calendar:interview/*")


def test_bare_star_matches_and_contains_everything():
    assert pattern_matches("*", "calendar:interview/x")
    assert pattern_matches("*", "")
    assert pattern_contains("*", "calendar:*")
    assert pattern_contains("*", "calendar:interview")
    assert pattern_contains("*", "*")


def test_prefix_pattern_does_not_contain_bare_literal():
    assert not pattern_contains("calendar:interview/*", "calendar:interview")
    assert not pattern_matches("calendar:interview/*", "calendar:interview")


def test_within_bounds_accepts():
    chain, root = chain_of(ROOT, CHILD)
    assert verify(chain, root) == ("node-0", "node-1")


def test_deny_added_by_delegate_accepts():
    chain, root = chain_of(ROOT, {**CHILD, "deny_resources": CHILD["deny_resources"] + ["calendar:interview/req-1042/panel-2/*"]})
    assert verify(chain, root) == ("node-0", "node-1")


def test_child_deny_blocks_request():
    chain, root = chain_of(ROOT, {**CHILD, "deny_resources": CHILD["deny_resources"] + ["calendar:interview/req-1042/slot-3"]})
    with pytest.raises(DelegationChainError, match="does not authorize"):
        verify(chain, root)


def test_widened_scope_rejected_even_when_request_is_inside():
    chain, root = chain_of(ROOT, {**CHILD, "resources": ["calendar:*"]})
    with pytest.raises(DelegationChainError, match="resources escalate"):
        verify(chain, root)


def test_dropped_deny_rejected():
    chain, root = chain_of(ROOT, {**CHILD, "deny_resources": []})
    with pytest.raises(DelegationChainError, match="drops a parent deny"):
        verify(chain, root)


def test_raised_effect_class_rejected():
    chain, root = chain_of(ROOT, {**CHILD, "max_effect_class": "external_send"})
    with pytest.raises(DelegationChainError, match="raises parent effect class"):
        verify(chain, root)


def test_requested_effect_above_ceiling_rejected():
    chain, root = chain_of(ROOT, CHILD)
    with pytest.raises(DelegationChainError, match="effect class exceeds"):
        verify(chain, root, effect="external_send")


def test_interior_wildcard_rejected():
    chain, root = chain_of(ROOT, {**CHILD, "resources": ["calendar:*/slot-3"]})
    with pytest.raises(DelegationChainError, match="only as the final character"):
        verify(chain, root)


def test_mixed_versions_rejected():
    v1_child = {"resources": ["calendar:interview/req-1042/slot-3"]}
    chain, root = chain_of(ROOT, v1_child, child_version="adae-delegation/1")
    with pytest.raises(DelegationChainError, match="share one delegation version"):
        verify(chain, root)


def test_v2_requires_effect_class():
    chain, root = chain_of(ROOT, CHILD)
    with pytest.raises(ValueError, match="requires required_effect_class"):
        verify(chain, root, effect=None)
