from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.binding import CrossLayerBindingError, CrossLayerBindingVerifier
from ada_ledger.delegation import sign_delegation
from ada_ledger.spiffe_workload_api import SpiffeWorkloadApiError

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
PEER = "spiffe://example.org/ns/prod/gateway"
OTHER_PEER = "spiffe://example.org/ns/prod/other"
SUBJECT = "agent:payments"


def _uint(value: int) -> str:
    return base64.urlsafe_b64encode(value.to_bytes((value.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


def _rsa_jwk(kid: str, private):
    numbers = private.public_key().public_numbers()
    return {
        "kty": "RSA", "use": "jwt-svid", "kid": kid, "alg": "RS256",
        "n": _uint(numbers.n), "e": _uint(numbers.e),
    }


def _ed_jwk(key, kid):
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode()}


def _chain(*, delegatee: str = SUBJECT):
    root_key = Ed25519PrivateKey.generate()
    agent_key = Ed25519PrivateKey.generate()
    payload = {
        "version": "adae-delegation/1", "id": "root-node", "root_id": "root-1",
        "parent_digest": None, "hop": 0, "issuer": "org:acme", "issuer_key_id": "root-key",
        "delegatee": delegatee, "audience": ["payments-api"], "actions": ["payment:read"],
        "resources": ["account:123"], "not_before": int(NOW.timestamp()) - 60,
        "expires_at": int((NOW + timedelta(hours=1)).timestamp()),
        "max_hops": 2, "max_calls": 5, "max_spend_minor": 1000,
        "currency": "USD", "delegatee_signing_key": _ed_jwk(agent_key, "agent-key"),
    }
    return [sign_delegation(payload, root_key)], _ed_jwk(root_key, "root-key")


class BundleProvider:
    def __init__(self, bundle):
        self.bundle = bundle
        self.error = None
        self.domains = []

    def get_bundle(self, trust_domain: str):
        self.domains.append(trust_domain)
        if self.error is not None:
            raise self.error
        return self.bundle


def _build_verifier(*, allowed_subjects=(SUBJECT,), audience="adae-gateway", peer=PEER):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = "gateway-key-1"
    jwk = _rsa_jwk(kid, private)
    token = jwt.encode(
        {
            "sub": peer, "aud": [audience], "exp": int((NOW + timedelta(minutes=5)).timestamp()),
            "iat": int(NOW.timestamp()), "jti": "gateway-jwt-1",
        },
        private, algorithm="RS256", headers={"kid": kid, "typ": "JWT"},
    )
    policy = {PEER: list(allowed_subjects)}
    provider = BundleProvider({"keys": [jwk]})
    _unused_chain, root_jwk = _chain()
    verifier = CrossLayerBindingVerifier(
        bundle_provider=provider,
        trust_domain="example.org",
        expected_svid_audience="adae-gateway",
        trusted_root_keys={"root-key": root_jwk},
        expected_root_issuer="org:acme",
        application_audience="payments-api",
        relay_policy=policy,
        relay_policy_id="relay-policy-prod",
        relay_policy_version="7",
        clock=lambda: NOW,
        svid_leeway_seconds=1,
    )
    return verifier, provider, token


def test_live_cross_layer_binding_verifies_tls_svid_oauth_and_delegation_together():
    chain, roots = _chain()
    verifier, provider, token = _build_verifier()
    verifier.trusted_root_keys = {"root-key": roots}
    identity, binding = verifier.verify_delegation(
        token=token,
        transport_peer_spiffe_id=PEER,
        application_principal=SUBJECT,
        transport_connection_id="tls-connection-1",
        delegation_chain=chain,
        action="payment:read",
        resource="account:123",
    )
    assert identity.transport_peer_spiffe_id == PEER
    assert identity.application_principal == SUBJECT
    assert identity.jwt_id == "gateway-jwt-1"
    assert binding.application_principal == SUBJECT
    assert binding.transport_peer_spiffe_id == PEER
    assert binding.relay_policy_id == "relay-policy-prod"
    assert len(binding.binding_digest) == 64
    assert provider.domains == ["example.org"]


def test_cross_layer_binding_rejects_jwt_svid_subject_not_equal_to_live_tls_peer():
    chain, root_jwk = _chain()
    verifier, _provider, token = _build_verifier(peer=OTHER_PEER)
    verifier.trusted_root_keys = {"root-key": root_jwk}
    with pytest.raises(CrossLayerBindingError, match="not authorized to relay|does not match"):
        verifier.verify_delegation(
            token=token, transport_peer_spiffe_id=PEER, application_principal=SUBJECT,
            transport_connection_id="tls-connection-1", delegation_chain=chain,
            action="payment:read", resource="account:123",
        )


def test_cross_layer_binding_rejects_oauth_subject_that_differs_from_delegation_delegatee():
    chain, root_jwk = _chain(delegatee="agent:other")
    verifier, _provider, token = _build_verifier(allowed_subjects=(SUBJECT, "agent:other"))
    verifier.trusted_root_keys = {"root-key": root_jwk}
    with pytest.raises(CrossLayerBindingError, match="does not match the authenticated OAuth subject"):
        verifier.verify_delegation(
            token=token, transport_peer_spiffe_id=PEER, application_principal=SUBJECT,
            transport_connection_id="tls-connection-1", delegation_chain=chain,
            action="payment:read", resource="account:123",
        )


def test_cross_layer_binding_rejects_peer_without_relay_policy_entry():
    _chain_value, _root = _chain()
    verifier, _provider, token = _build_verifier()
    verifier.relay_policy = {}
    with pytest.raises(CrossLayerBindingError, match="not authorized to relay"):
        verifier.verify_identity(
            token=token, transport_peer_spiffe_id=PEER, application_principal=SUBJECT,
            transport_connection_id="tls-connection-1",
        )


def test_cross_layer_binding_fails_closed_when_bundle_provider_is_stale_or_unavailable():
    chain, root_jwk = _chain()
    verifier, provider, token = _build_verifier()
    verifier.trusted_root_keys = {"root-key": root_jwk}
    provider.error = SpiffeWorkloadApiError("bundle stale")
    with pytest.raises(CrossLayerBindingError, match="fresh SPIFFE bundle"):
        verifier.verify_delegation(
            token=token, transport_peer_spiffe_id=PEER, application_principal=SUBJECT,
            transport_connection_id="tls-connection-1", delegation_chain=chain,
            action="payment:read", resource="account:123",
        )


def test_cross_layer_binding_rejects_jwt_svid_for_wrong_audience():
    chain, root_jwk = _chain()
    verifier, _provider, token = _build_verifier(audience="wrong-service")
    verifier.trusted_root_keys = {"root-key": root_jwk}
    with pytest.raises(CrossLayerBindingError, match="could not be verified"):
        verifier.verify_delegation(
            token=token, transport_peer_spiffe_id=PEER, application_principal=SUBJECT,
            transport_connection_id="tls-connection-1", delegation_chain=chain,
            action="payment:read", resource="account:123",
        )


@pytest.mark.asyncio
async def test_mcp_authorize_tool_enforces_request_scoped_tls_jwt_and_delegation_binding(monkeypatch):
    from types import SimpleNamespace

    from mcp.server.auth.provider import AccessToken
    from mcp.server.mcpserver import Context
    from starlette.requests import Request

    import ada_ledger.mcp_server as mcp_adapter
    from ada_ledger.interop import SpiffeId
    from ada_ledger.mcp_server import (
        ADAE_SCOPE_AUTHORIZE,
        ADAE_SCOPE_CONNECT,
        McpAuthorizationDecision,
        create_adae_mcp_server,
    )
    from ada_ledger.x509_svid import VerifiedSpiffeX509Svid

    chain, root_jwk = _chain()
    verifier, _provider, _token = _build_verifier()
    verifier.trusted_root_keys = {"root-key": root_jwk}
    jwt_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwt_kid = "gateway-key-1"
    jwt_jwk = _rsa_jwk(jwt_kid, jwt_private)
    jwt_token = jwt.encode(
        {
            "sub": PEER, "aud": ["adae-gateway"],
            "exp": int((NOW + timedelta(minutes=5)).timestamp()),
            "iat": int(NOW.timestamp()), "jti": "mcp-svid-1",
        },
        jwt_private, algorithm="RS256", headers={"kid": jwt_kid, "typ": "JWT"},
    )
    verifier.bundle_provider.bundle = {"keys": [jwt_jwk]}

    class Backend:
        def __init__(self):
            self.request = None

        async def authorize_action(self, request):
            self.request = request
            return McpAuthorizationDecision(
                allowed=False, decision_id="deny-1", tenant_id=request.principal.tenant_id,
                subject=request.principal.subject, action=request.action, resource=request.resource,
                audience=request.audience, delegation_digest=request.delegation_digest,
                evidence_digest="a" * 64, policy_version="test-v1",
                revocation_current_epoch=3, revocation_acknowledged_epoch=3,
                revocation_fresh=True, reason="policy-denied",
            )

        async def check_revocation(self, request):
            raise AssertionError("not expected")

    backend = Backend()
    server = create_adae_mcp_server(
        backend=backend,
        token_verifier=object(),
        issuer_url="https://identity.example.com/",
        resource_server_url="https://adae.example.com/mcp",
        cross_layer_verifier=verifier,
        require_cross_layer_binding=True,
    )
    access = AccessToken(
        token="access-test", client_id="agent-runtime",
        scopes=[ADAE_SCOPE_CONNECT, ADAE_SCOPE_AUTHORIZE],
        resource="https://adae.example.com/mcp", subject=SUBJECT,
        claims={"sub": SUBJECT, "tenant_id": "tenant-123"},
    )
    monkeypatch.setattr(mcp_adapter, "get_access_token", lambda: access)
    peer = VerifiedSpiffeX509Svid(
        spiffe_id=SpiffeId("example.org", "/ns/prod/gateway"),
        serial_number=7, not_before=NOW, not_after=NOW + timedelta(hours=1),
        sha256_fingerprint="b" * 64,
    )
    scope = {
        "type": "http", "method": "POST", "path": "/mcp",
        "headers": [
            (b"x-spiffe-jwt-svid", jwt_token.encode("ascii")),
            (b"x-spiffe-id", b"spiffe://example.org/ns/attacker/header"),
        ],
        "state": {
            "adae_verified_transport_peer": peer,
            "adae_transport_connection_id": "connection-derived-by-host",
        },
    }
    context = Context(mcp_server=server)
    object.__setattr__(context, "_request_context", SimpleNamespace(request=Request(scope)))
    result = await server.call_tool(
        "adae_authorize_action",
        {
            "action": "payment:read", "resource": "account:123", "audience": "payments-api",
            "delegation_chain": chain,
        },
        context=context,
    )
    assert backend.request is not None
    assert backend.request.cross_layer_identity.transport_peer_spiffe_id == PEER
    assert backend.request.cross_layer_identity.application_principal == SUBJECT
    assert backend.request.cross_layer_binding.transport_peer_spiffe_id == PEER
    assert backend.request.cross_layer_binding.application_principal == SUBJECT
    assert result.is_error is False


@pytest.mark.asyncio
async def test_mcp_authorize_tool_fails_closed_when_signed_svid_does_not_match_tls_peer(monkeypatch):
    from types import SimpleNamespace

    from mcp.server.auth.provider import AccessToken
    from mcp.server.mcpserver import Context
    from starlette.requests import Request

    import ada_ledger.mcp_server as mcp_adapter
    from ada_ledger.interop import SpiffeId
    from ada_ledger.mcp_server import (
        ADAE_SCOPE_AUTHORIZE,
        ADAE_SCOPE_CONNECT,
        create_adae_mcp_server,
    )
    from ada_ledger.x509_svid import VerifiedSpiffeX509Svid

    chain, root_jwk = _chain()
    verifier, _provider, _token = _build_verifier(peer=OTHER_PEER)
    verifier.trusted_root_keys = {"root-key": root_jwk}
    backend_calls = []

    class Backend:
        async def authorize_action(self, request):
            backend_calls.append(request)
            raise AssertionError("invalid cross-layer identity must stop before the backend")

        async def check_revocation(self, request):
            raise AssertionError("not expected")

    server = create_adae_mcp_server(
        backend=Backend(), token_verifier=object(), issuer_url="https://identity.example.com/",
        resource_server_url="https://adae.example.com/mcp", cross_layer_verifier=verifier,
        require_cross_layer_binding=True,
    )
    access = AccessToken(
        token="access-test", client_id="agent-runtime", scopes=[ADAE_SCOPE_CONNECT, ADAE_SCOPE_AUTHORIZE],
        resource="https://adae.example.com/mcp", subject=SUBJECT,
        claims={"sub": SUBJECT, "tenant_id": "tenant-123"},
    )
    monkeypatch.setattr(mcp_adapter, "get_access_token", lambda: access)
    peer = VerifiedSpiffeX509Svid(
        spiffe_id=SpiffeId("example.org", "/ns/prod/gateway"), serial_number=7,
        not_before=NOW, not_after=NOW + timedelta(hours=1), sha256_fingerprint="c" * 64,
    )
    # The signed SVID authenticates another SPIFFE subject; the TLS identity is authoritative.
    other_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_jwk = _rsa_jwk("other-key", other_private)
    other_token = jwt.encode(
        {"sub": OTHER_PEER, "aud": ["adae-gateway"], "exp": int((NOW + timedelta(minutes=5)).timestamp()),
         "iat": int(NOW.timestamp()), "jti": "mcp-svid-other"},
        other_private, algorithm="RS256", headers={"kid": "other-key"},
    )
    verifier.bundle_provider.bundle = {"keys": [other_jwk]}
    scope = {
        "type": "http", "method": "POST", "path": "/mcp",
        "headers": [(b"x-spiffe-jwt-svid", other_token.encode("ascii"))],
        "state": {"adae_verified_transport_peer": peer, "adae_transport_connection_id": "connection-2"},
    }
    context = Context(mcp_server=server)
    object.__setattr__(context, "_request_context", SimpleNamespace(request=Request(scope)))
    result = await server.call_tool(
        "adae_authorize_action",
        {"action": "payment:read", "resource": "account:123", "audience": "payments-api", "delegation_chain": chain},
        context=context,
    )
    assert backend_calls == []
    assert result.is_error is False
    assert "authorization_backend_unavailable_or_invalid" in str(result.content)
