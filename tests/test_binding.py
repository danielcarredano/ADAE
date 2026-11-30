from __future__ import annotations

import base64
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.binding import CrossLayerBindingError, verify_cross_layer_binding
from ada_ledger.delegation import sign_delegation
from ada_ledger.interop import SpiffeId, VerifiedSpiffeJwtSvid

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
PEER = "spiffe://example.org/ns/prod/gateway"


def jwk(key, kid):
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}


def make_chain():
    root_key = Ed25519PrivateKey.generate()
    agent_key = Ed25519PrivateKey.generate()
    root_payload = {
        "version": "adae-delegation/1", "id": "root-node", "root_id": "root-1",
        "parent_digest": None, "hop": 0, "issuer": "org:acme",
        "issuer_key_id": "root-key", "delegatee": "agent:payments",
        "audience": ["payments-api"], "actions": ["payment:read"],
        "resources": ["account:123"], "not_before": 1796040000,
        "expires_at": 1796043600, "max_hops": 2, "max_calls": 5,
        "max_spend_minor": 1000, "currency": "USD",
        "delegatee_signing_key": jwk(agent_key, "agent-key"),
    }
    return [sign_delegation(root_payload, root_key)], jwk(root_key, "root-key")


def svid(subject=PEER):
    return VerifiedSpiffeJwtSvid(
        spiffe_id=SpiffeId("example.org", "/ns/prod/gateway"),
        audience=("adae-gateway",), expires_at=NOW.replace(hour=13),
        key_id="gateway-key", algorithm="EdDSA", jwt_id="svid-123", claims={"sub": subject},
    )


def verify(chain, root, **overrides):
    args = {
        "transport_peer_spiffe_id": PEER,
        "transport_connection_id": "tls-conn-123",
        "verified_svid": svid(),
        "expected_svid_audience": "adae-gateway",
        "delegation_chain": chain,
        "trusted_root_keys": {"root-key": root},
        "expected_root_issuer": "org:acme",
        "application_audience": "payments-api",
        "action": "payment:read",
        "resource": "account:123",
        "relay_policy": {PEER: ["agent:payments"]},
        "relay_policy_id": "relay-policy-prod",
        "relay_policy_version": "7",
        "now": NOW,
    }
    args.update(overrides)
    return verify_cross_layer_binding(**args)


def test_gateway_transport_identity_is_explicitly_bound_to_app_principal():
    chain, root = make_chain()
    result = verify(chain, root)
    assert result.transport_peer_spiffe_id == PEER
    assert result.application_principal == "agent:payments"
    assert result.root_principal == "org:acme"
    assert result.delegation_ids == ("root-node",)
    assert len(result.binding_digest) == 64


def test_network_peer_cannot_be_inferred_from_http_claim():
    chain, root = make_chain()
    with pytest.raises(CrossLayerBindingError, match="does not match authenticated TLS peer"):
        verify(chain, root, verified_svid=VerifiedSpiffeJwtSvid(
            spiffe_id=SpiffeId("example.org", "/ns/prod/other"),
            audience=("adae-gateway",), expires_at=NOW.replace(hour=13),
            key_id="other-key", algorithm="EdDSA", jwt_id="svid-456", claims={},
        ))


def test_gateway_requires_explicit_relay_policy():
    chain, root = make_chain()
    with pytest.raises(CrossLayerBindingError, match="no explicit application identity binding"):
        verify(chain, root, relay_policy={})


def test_gateway_cannot_relay_unapproved_application_principal():
    chain, root = make_chain()
    with pytest.raises(CrossLayerBindingError, match="not authorized to relay"):
        verify(chain, root, relay_policy={PEER: ["agent:other"]})


def test_svid_must_target_transport_service_audience():
    chain, root = make_chain()
    with pytest.raises(CrossLayerBindingError, match="not issued for this transport service"):
        verify(chain, root, expected_svid_audience="other-service")


def test_expired_workload_svid_is_rejected():
    chain, root = make_chain()
    expired = VerifiedSpiffeJwtSvid(
        spiffe_id=SpiffeId("example.org", "/ns/prod/gateway"),
        audience=("adae-gateway",), expires_at=NOW,
        key_id="gateway-key", algorithm="EdDSA", jwt_id="svid-expired", claims={},
    )
    with pytest.raises(CrossLayerBindingError, match="has expired"):
        verify(chain, root, verified_svid=expired)

