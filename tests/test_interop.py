from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ada_ledger.interop import (
    InteropCredentialError,
    extract_oauth8693_context,
    parse_spiffe_id,
    verify_jwt_svid,
)


def test_parse_spiffe_id_valid_and_root_authority():
    assert parse_spiffe_id("spiffe://example.org/ns/prod/agent").value == (
        "spiffe://example.org/ns/prod/agent"
    )
    root = parse_spiffe_id("spiffe://example.org")
    assert root.trust_domain == "example.org"
    assert root.path == ""


@pytest.mark.parametrize(
    "value",
    [
        "https://example.org/agent",
        "spiffe:///agent",
        "spiffe://EXAMPLE.org/agent",
        "spiffe://example.org:443/agent",
        "spiffe://user@example.org/agent",
        "spiffe://example.org/a//b",
        "spiffe://example.org/./agent",
        "spiffe://example.org/../agent",
        "spiffe://example.org/agent/",
        "spiffe://example.org/a%2fb",
        "spiffe://example.org/agent?x=1",
        "spiffe://example.org/agent#frag",
        "spiffe://example.org/agent name",
    ],
)
def test_parse_spiffe_id_rejects_invalid_uri_forms(value):
    with pytest.raises(InteropCredentialError):
        parse_spiffe_id(value)


def test_verify_jwt_svid_from_explicit_bundle_and_audience():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_numbers()
    def b64uint(number: int) -> str:
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    jwk = {
        "kty": "RSA",
        "use": "jwt-svid",
        "kid": "spiffe-key-1",
        "alg": "RS256",
        "n": b64uint(public.n),
        "e": b64uint(public.e),
    }
    now = datetime.now(UTC).replace(microsecond=0)
    token = jwt.encode(
        {
            "sub": "spiffe://example.org/ns/prod/agent",
            "aud": ["adae-verifier"],
            "exp": int((now + timedelta(minutes=2)).timestamp()),
            "jti": "svid-1",
        },
        private,
        algorithm="RS256",
        headers={"kid": "spiffe-key-1", "typ": "JWT"},
    )
    result = verify_jwt_svid(
        token,
        trust_domain="example.org",
        bundle={"keys": [jwk]},
        audience="adae-verifier",
        now=now,
    )
    assert result.spiffe_id.value == "spiffe://example.org/ns/prod/agent"
    assert result.key_id == "spiffe-key-1"
    assert result.jwt_id == "svid-1"


def test_jwt_svid_rejects_wrong_trust_domain_or_audience():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_numbers()
    def b64uint(number: int) -> str:
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    jwk = {
        "kty": "RSA", "use": "jwt-svid", "kid": "spiffe-key-2", "alg": "RS256",
        "n": b64uint(public.n), "e": b64uint(public.e),
    }
    now = datetime.now(UTC).replace(microsecond=0)
    token = jwt.encode(
        {
            "sub": "spiffe://other.org/workload",
            "aud": "other-service",
            "exp": int((now + timedelta(minutes=2)).timestamp()),
        },
        private,
        algorithm="RS256",
        headers={"kid": "spiffe-key-2"},
    )
    with pytest.raises(InteropCredentialError, match="audience"):
        verify_jwt_svid(
            token, trust_domain="example.org", bundle={"keys": [jwk]},
            audience="adae-verifier", now=now,
        )


def test_jwt_svid_rejects_wrong_key_use():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_numbers()
    def b64uint(number: int) -> str:
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    jwk = {
        "kty": "RSA", "use": "x509-svid", "kid": "spiffe-key-3", "alg": "RS256",
        "n": b64uint(public.n), "e": b64uint(public.e),
    }
    now = datetime.now(UTC).replace(microsecond=0)
    token = jwt.encode(
        {
            "sub": "spiffe://example.org/workload", "aud": "adae-verifier",
            "exp": int((now + timedelta(minutes=2)).timestamp()),
        },
        private, algorithm="RS256", headers={"kid": "spiffe-key-3"},
    )
    with pytest.raises(InteropCredentialError, match="exactly one"):
        verify_jwt_svid(
            token, trust_domain="example.org", bundle={"keys": [jwk]},
            audience="adae-verifier", now=now,
        )


def test_jwt_svid_rejects_wrong_trust_domain_with_correct_audience():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_numbers()
    def b64uint(number: int) -> str:
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    jwk = {
        "kty": "RSA", "use": "jwt-svid", "kid": "spiffe-key-4", "alg": "RS256",
        "n": b64uint(public.n), "e": b64uint(public.e),
    }
    now = datetime.now(UTC).replace(microsecond=0)
    token = jwt.encode(
        {"sub": "spiffe://other.org/workload", "aud": "adae-verifier",
         "exp": int((now + timedelta(minutes=2)).timestamp())},
        private, algorithm="RS256", headers={"kid": "spiffe-key-4"},
    )
    with pytest.raises(InteropCredentialError, match="outside the configured trust domain"):
        verify_jwt_svid(
            token, trust_domain="example.org", bundle={"keys": [jwk]},
            audience="adae-verifier", now=now,
        )


def test_jwt_svid_rejects_expired_token_and_unknown_jose_header():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_numbers()
    def b64uint(number: int) -> str:
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    jwk = {
        "kty": "RSA", "use": "jwt-svid", "kid": "spiffe-key-5", "alg": "RS256",
        "n": b64uint(public.n), "e": b64uint(public.e),
    }
    now = datetime.now(UTC).replace(microsecond=0)
    base_claims = {
        "sub": "spiffe://example.org/workload", "aud": "adae-verifier",
        "exp": int((now + timedelta(minutes=2)).timestamp()),
    }
    expired = jwt.encode(
        {**base_claims, "exp": int((now - timedelta(seconds=60)).timestamp())},
        private, algorithm="RS256", headers={"kid": "spiffe-key-5"},
    )
    with pytest.raises(InteropCredentialError, match="expired"):
        verify_jwt_svid(
            expired, trust_domain="example.org", bundle={"keys": [jwk]},
            audience="adae-verifier", now=now,
        )
    unknown_header = jwt.encode(
        base_claims, private, algorithm="RS256",
        headers={"kid": "spiffe-key-5", "x5t": "not-permitted-by-jwt-svid"},
    )
    with pytest.raises(InteropCredentialError, match="unsupported JOSE header"):
        verify_jwt_svid(
            unknown_header, trust_domain="example.org", bundle={"keys": [jwk]},
            audience="adae-verifier", now=now,
        )


def test_jwt_svid_bundle_private_key_material_is_rejected():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_numbers()
    def b64uint(number: int) -> str:
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    jwk = {
        "kty": "RSA", "use": "jwt-svid", "kid": "private-test", "alg": "RS256",
        "n": b64uint(public.n), "e": b64uint(public.e), "d": "private",
    }
    now = datetime.now(UTC).replace(microsecond=0)
    token = jwt.encode(
        {"sub": "spiffe://example.org/workload", "aud": "adae-verifier",
         "exp": int((now + timedelta(minutes=2)).timestamp())},
        private, algorithm="RS256", headers={"kid": "private-test"},
    )
    with pytest.raises(InteropCredentialError, match="private JWK"):
        verify_jwt_svid(
            token, trust_domain="example.org", bundle={"keys": [jwk]},
            audience="adae-verifier",
        )


def test_oauth8693_actor_chain_preserves_current_and_prior_order():
    claims = {
        "iss": "https://issuer.example",
        "sub": "user-1",
        "aud": "https://service.example",
        "scope": "read write",
        "act": {
            "iss": "https://agents.example",
            "sub": "agent-3",
            "act": {
                "iss": "https://agents.example",
                "sub": "agent-2",
                "act": {"sub": "agent-1"},
            },
        },
        "may_act": {"iss": "https://agents.example", "sub": "agent-4"},
    }
    context = extract_oauth8693_context(claims)
    assert context.subject.subject == "user-1"
    assert context.current_actor.subject == "agent-3"
    assert [actor.subject for actor in context.prior_actors] == ["agent-2", "agent-1"]
    assert context.authorized_actor.subject == "agent-4"
    assert context.scopes == ("read", "write")
    assert context.audience == ("https://service.example",)


def test_oauth8693_parser_rejects_malformed_or_excessive_actor_chains():
    with pytest.raises(InteropCredentialError, match="requires a non-empty sub"):
        extract_oauth8693_context({"sub": "user", "act": {"iss": "issuer"}})
    claims = {"sub": "user"}
    node = {}
    claims["act"] = node
    for i in range(17):
        nxt = {}
        node["sub"] = f"agent-{i}"
        node["act"] = nxt
        node = nxt
    with pytest.raises(InteropCredentialError, match="16-hop"):
        extract_oauth8693_context(claims)

