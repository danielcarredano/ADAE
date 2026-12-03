from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ada_ledger.oidc import OidcJwksTokenVerifier

ISSUER = "https://identity.example.com/"
JWKS = "https://identity.example.com/.well-known/jwks.json"
RESOURCE = "https://adae.example.com/mcp"
TENANT = str(uuid.uuid4())


class FakeResolver:
    def __init__(self, key):
        self.key = key

    def get_signing_key_from_jwt(self, token):
        return SimpleNamespace(key=self.key)


@pytest.fixture(scope="module")
def rsa_keys():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


def issue_token(private_key, **overrides):
    now = datetime.now(UTC)
    claims = {
        "iss": ISSUER,
        "sub": "agent:payments-bot",
        "aud": RESOURCE,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
        "tenant_id": TENANT,
        "client_id": "agent-runtime",
        "scope": "adae:connect adae:authorize adae:execute",
    }
    claims.update(overrides)
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "oidc-key", "typ": "at+jwt"})


def verifier(public_key):
    return OidcJwksTokenVerifier(
        issuer=ISSUER,
        jwks_url=JWKS,
        audience=RESOURCE,
        key_resolver=FakeResolver(public_key),
    )


@pytest.mark.asyncio
async def test_oidc_verifier_returns_trusted_mcp_access_token(rsa_keys):
    private, public = rsa_keys
    verified = await verifier(public).verify_token(issue_token(private))
    assert verified is not None
    assert verified.subject == "agent:payments-bot"
    assert verified.client_id == "agent-runtime"
    assert verified.resource == RESOURCE
    assert verified.scopes == ["adae:connect", "adae:authorize", "adae:execute"]
    assert verified.claims["tenant_id"] == TENANT
    assert verified.expires_at > int(datetime.now(UTC).timestamp())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://attacker.example/"},
        {"aud": "https://other.example/mcp"},
        {"tenant_id": "not-a-uuid"},
        {"client_id": "agent-runtime", "azp": "different-client"},
        {"scope": "adae:connect adae:connect"},
        {"scope": 42},
    ],
)
async def test_oidc_verifier_rejects_wrong_issuer_audience_or_claims(rsa_keys, overrides):
    private, public = rsa_keys
    assert await verifier(public).verify_token(issue_token(private, **overrides)) is None


@pytest.mark.asyncio
async def test_oidc_verifier_rejects_expired_tokens(rsa_keys):
    private, public = rsa_keys
    expired = int((datetime.now(UTC) - timedelta(minutes=5)).timestamp())
    assert await verifier(public).verify_token(issue_token(private, exp=expired)) is None


@pytest.mark.asyncio
async def test_oidc_verifier_rejects_untrusted_algorithm_and_jose_headers(rsa_keys):
    private, public = rsa_keys
    secret_token = jwt.encode(
        {"iss": ISSUER, "sub": "a", "aud": RESOURCE, "iat": 1, "exp": 9999999999,
         "tenant_id": TENANT, "client_id": "agent-runtime", "scope": "adae:connect"},
        "not-an-rsa-key-that-is-at-least-32-bytes-long", algorithm="HS256", headers={"kid": "oidc-key"},
    )
    jku_token = jwt.encode(
        {"iss": ISSUER, "sub": "a", "aud": RESOURCE, "iat": 1, "exp": 9999999999,
         "tenant_id": TENANT, "client_id": "agent-runtime", "scope": "adae:connect"},
        private, algorithm="RS256", headers={"kid": "oidc-key", "jku": "https://attacker.example/jwks"},
    )
    assert await verifier(public).verify_token(secret_token) is None
    assert await verifier(public).verify_token(jku_token) is None


def test_oidc_configuration_requires_https_and_asymmetric_algorithms():
    with pytest.raises(ValueError):
        OidcJwksTokenVerifier(issuer="http://identity.example.com", jwks_url=JWKS, audience=RESOURCE)
    with pytest.raises(ValueError):
        OidcJwksTokenVerifier(issuer=ISSUER, jwks_url=JWKS, audience=RESOURCE, algorithms=("HS256",))


@pytest.mark.asyncio
async def test_tenant_comes_from_registry_and_spoofed_claim_is_rejected(rsa_keys):
    private, public = rsa_keys
    mapped = str(uuid.uuid4())
    strict = OidcJwksTokenVerifier(issuer=ISSUER, jwks_url=JWKS, audience=RESOURCE, key_resolver=FakeResolver(public),
                                   tenant_resolver=lambda iss, sub, claims: mapped if sub == "agent:payments-bot" else None)
    assert await strict.verify_token(issue_token(private)) is None  # raw claim TENANT conflicts with registry
    verified = await strict.verify_token(issue_token(private, tenant_id=mapped))
    assert verified.claims["tenant_id"] == mapped
    no_claim = issue_token(private)
    import jwt as _jwt
    claims = _jwt.decode(no_claim, options={"verify_signature": False})
    claims.pop("tenant_id")
    token = _jwt.encode(claims, private, algorithm="RS256", headers={"kid": "oidc-key", "typ": "at+jwt"})
    assert (await strict.verify_token(token)).claims["tenant_id"] == mapped
    assert await strict.verify_token(issue_token(private, sub="agent:unmapped", tenant_id=mapped)) is None


@pytest.mark.asyncio
async def test_certificate_bound_and_at_jwt_typ_requirements(rsa_keys):
    private, public = rsa_keys
    strict = OidcJwksTokenVerifier(issuer=ISSUER, jwks_url=JWKS, audience=RESOURCE, key_resolver=FakeResolver(public),
                                   require_certificate_bound=True, require_at_jwt_typ=True)
    assert await strict.verify_token(issue_token(private)) is None
    assert await strict.verify_token(issue_token(private, cnf={"x5t#S256": "B" * 43})) is not None
    id_token_style = jwt.encode(
        _jwt_claims := {**jwt.decode(issue_token(private, cnf={"x5t#S256": "B" * 43}), options={"verify_signature": False})},
        private, algorithm="RS256", headers={"kid": "oidc-key", "typ": "JWT"})
    assert _jwt_claims and await strict.verify_token(id_token_style) is None
