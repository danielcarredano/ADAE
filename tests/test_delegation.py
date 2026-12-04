from __future__ import annotations

import base64
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    sign_delegation,
    verify_delegation_chain,
)

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
EXP = 1796043600


def jwk(key, kid):
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}


def payload(key, issuer, issuer_kid, delegatee, hop, parent_digest,
            actions=None, resources=None, audience=None, calls=10, spend=1000):
    return {
        "version": "adae-delegation/1", "id": f"node-{hop}", "root_id": "root-1",
        "parent_digest": parent_digest, "hop": hop, "issuer": issuer,
        "issuer_key_id": issuer_kid, "delegatee": delegatee,
        "audience": audience or ["payments-api"],
        "actions": actions or ["payment:read", "payment:create"],
        "resources": resources or ["account:123"], "not_before": int(NOW.timestamp()) - 100,
        "expires_at": EXP, "max_hops": 4, "max_calls": calls,
        "max_spend_minor": spend, "currency": "USD", "delegatee_signing_key": key,
    }


def fixture_chain():
    root_key, a_key, b_key, c_key = (Ed25519PrivateKey.generate() for _ in range(4))
    root = sign_delegation(
        payload(jwk(a_key, "a-key"), "org:acme", "root-key", "agent:a", 0, None), root_key)
    child = sign_delegation(
        payload(jwk(b_key, "b-key"), "agent:a", "a-key", "agent:b", 1,
                delegation_digest(root), actions=["payment:read"], calls=8, spend=800), a_key)
    grandchild = sign_delegation(
        payload(jwk(c_key, "c-key"), "agent:b", "b-key", "agent:c", 2,
                delegation_digest(child), actions=["payment:read"], calls=5, spend=500), b_key)
    return [root, child, grandchild], jwk(root_key, "root-key")


def verify(chain, root_jwk, **kwargs):
    return verify_delegation_chain(
        chain, trusted_root_keys={"root-key": root_jwk}, expected_root_issuer="org:acme",
        expected_audience="payments-api", required_action="payment:read",
        required_resource="account:123", now=NOW, **kwargs)


def test_three_hop_delegator_bound_chain_verifies():
    chain, root = fixture_chain()
    assert verify(chain, root) == ("node-0", "node-1", "node-2")


def test_child_must_be_signed_by_parent_delegated_key():
    chain, root = fixture_chain()
    chain[1] = sign_delegation(chain[1]["payload"], Ed25519PrivateKey.generate())
    with pytest.raises(DelegationChainError, match="signature verification failed"):
        verify(chain, root)


@pytest.mark.parametrize(("field", "value", "message"), [
    ("actions", ["payment:read", "payment:delete"], "actions escalate"),
    ("resources", ["account:123", "account:999"], "resources escalate"),
    ("audience", ["payments-api", "admin-api"], "audience escalates"),
    ("max_calls", 11, "call ceiling"),
    ("max_spend_minor", 1001, "spend ceiling"),
])
def test_child_cannot_escalate_parent_authority(field, value, message):
    root_key, a_key, b_key = (Ed25519PrivateKey.generate() for _ in range(3))
    root = sign_delegation(
        payload(jwk(a_key, "a-key"), "org:acme", "root-key", "agent:a", 0, None), root_key)
    child_payload = payload(jwk(b_key, "b-key"), "agent:a", "a-key", "agent:b", 1,
                             delegation_digest(root), actions=["payment:read"], calls=8, spend=800)
    child_payload[field] = value
    child = sign_delegation(child_payload, a_key)
    with pytest.raises(DelegationChainError, match=message):
        verify([root, child], jwk(root_key, "root-key"))


def test_child_parent_digest_binds_complete_signed_parent():
    chain, root = fixture_chain()
    chain[1]["payload"]["parent_digest"] = "0" * 64
    with pytest.raises(DelegationChainError, match="preceding parent"):
        verify(chain, root)


def test_resource_must_be_authorized():
    chain, root = fixture_chain()
    with pytest.raises(DelegationChainError, match="does not authorize"):
        verify_delegation_chain(
            chain, trusted_root_keys={"root-key": root}, expected_root_issuer="org:acme",
            expected_audience="payments-api", required_action="payment:read",
            required_resource="account:999", now=NOW)


def test_chain_depth_is_bounded():
    chain, root = fixture_chain()
    with pytest.raises(DelegationChainError, match="maximum configured depth"):
        verify(chain, root, max_chain_length=2)


def test_root_issuer_must_match_trusted_principal():
    chain, root = fixture_chain()
    with pytest.raises(DelegationChainError, match="root issuer"):
        verify_delegation_chain(
            chain, trusted_root_keys={"root-key": root}, expected_root_issuer="org:other",
            expected_audience="payments-api", required_action="payment:read",
            required_resource="account:123", now=NOW)



@pytest.mark.parametrize("field", ["max_calls", "max_spend_minor"])
def test_signed_delegation_integer_boundary(field):
    root_key = Ed25519PrivateKey.generate()
    child_key = Ed25519PrivateKey.generate()
    claims = payload(jwk(child_key, "a-key"), "org:acme", "root-key", "agent:a", 0, None)
    root_jwk = jwk(root_key, "root-key")
    claims[field] = 2**53 - 1
    assert verify([sign_delegation(claims, root_key)], root_jwk) == ("node-0",)
    claims[field] = 2**53
    with pytest.raises(DelegationChainError, match=rf"{field} is outside the I-JSON safe integer range"):
        verify([sign_delegation(claims, root_key)], root_jwk)
