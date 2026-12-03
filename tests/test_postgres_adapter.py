from __future__ import annotations

import asyncio
import base64
from datetime import UTC, datetime, timedelta

import pytest
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.canonical_json import canonicalize_json
from ada_ledger.http_signatures import sign_http_message
from ada_ledger.interop import SpiffeId, VerifiedSpiffeJwtSvid
from ada_ledger.postgres import LedgerRejected, PostgresLedger
from ada_ledger.trust import jwk_thumbprint


class FakeCursor:
    async def fetchone(self):
        return ({"accepted_actions": 1, "nonce_consumed": True},)


class FakeTransaction:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class FakeConnection:
    def __init__(self):
        self.calls = []

    def transaction(self):
        return FakeTransaction()

    async def execute(self, statement, params):
        self.calls.append((statement, params))
        return FakeCursor()


class FakeConnectionContext:
    def __init__(self, conn):
        self.conn = conn

    async def __aenter__(self):
        return self.conn

    async def __aexit__(self, *args):
        return False


class FakePool:
    def __init__(self, *args, **kwargs):
        self.conn = FakeConnection()
        self.options = kwargs

    async def open(self):
        pass

    async def wait(self):
        pass

    async def close(self):
        pass

    def connection(self):
        return FakeConnectionContext(self.conn)




class RowsCursor:
    def __init__(self, rows):
        self.rows = rows

    async def fetchall(self):
        return self.rows


class RowsConnection:
    def __init__(self, rows):
        self.rows = rows
        self.calls = []

    async def execute(self, statement, params):
        self.calls.append((statement, params))
        return RowsCursor(self.rows)


class RowsPool:
    def __init__(self, rows):
        self.conn = RowsConnection(rows)

    def connection(self):
        return FakeConnectionContext(self.conn)


def make_executor_jwk():
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "kid": "executor-key-1",
        "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
    }
    return private, jwk


def test_resolve_executor_keys_only_from_active_subject_bound_anchor_rows():
    private, jwk = make_executor_jwk()
    rows = [("executor-key-1", jwk, jwk_thumbprint(jwk))]
    pool = RowsPool(rows)
    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: pool)
    keys = asyncio.run(ledger.resolve_executor_public_keys(
        tenant_id="00000000-0000-0000-0000-000000000001",
        spiffe_id="spiffe://example.org/agents/agent-a",
    ))
    signature = private.sign(b"action evidence")
    keys["executor-key-1"].verify(signature, b"action evidence")
    statement, params = pool.conn.calls[0]
    assert "key_type='executor'" in statement
    assert "status='active'" in statement
    assert params[1] == "spiffe://example.org/agents/agent-a"


def test_resolve_executor_keys_rejects_thumbprint_mismatch():
    _, jwk = make_executor_jwk()
    pool = RowsPool([("executor-key-1", jwk, "A" * 43)])
    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: pool)
    with pytest.raises(LedgerRejected, match="thumbprint"):
        asyncio.run(ledger.resolve_executor_public_keys(
            tenant_id="00000000-0000-0000-0000-000000000001",
            spiffe_id="spiffe://example.org/agents/agent-a",
        ))


class CapturingLedger(PostgresLedger):
    def __init__(self, *args, public_keys=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.public_keys = public_keys or {}

    async def resolve_executor_public_keys(self, *, tenant_id: str, spiffe_id: str):
        self.resolved_subject = (tenant_id, spiffe_id)
        return self.public_keys

    async def require_revocation_freshness(
        self, *, tenant_id: str, consumer_id: str, max_cache_age_seconds: int = 5
    ):
        self.revocation_subject = (tenant_id, consumer_id, max_cache_age_seconds)

    async def consume_bundle(self, **kwargs):
        self.captured = kwargs
        return {"accepted_actions": len(kwargs["actions"]), "nonce_consumed": True}


class LocalEd25519Signer:
    algorithm = "EdDSA"

    def __init__(self):
        self.key_id = "spiffe://example.org/agent-a"
        self.kid = self.key_id
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key()

    def sign(self, message: bytes) -> bytes:
        return self.private.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        try:
            self.public.verify(signature, message)
            return True
        except InvalidSignature:
            return False


def make_signed_bundle(actions):
    tenant_id = "00000000-0000-0000-0000-000000000001"
    delegations = [{"delegation_digest": "del-1", "max_calls": 2}]
    evidence = []
    verification = {"policy_version": "v1"}
    payload = {
        "tenant_id": tenant_id,
        "actions": actions,
        "delegations": delegations,
        "evidence": evidence,
        "verification": verification,
    }
    body = canonicalize_json(payload)
    message = requests.Request(
        "POST", "https://agent.example.org/v1/actions",
        data=body, headers={"Content-Type": "application/json"},
    ).prepare()
    signer = LocalEd25519Signer()
    now = datetime.now(UTC).replace(microsecond=0)
    signed = sign_http_message(
        message, body=body, signer=signer,
        nonce="a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
        created=now, expires=now + timedelta(minutes=2),
    )
    return tenant_id, delegations, evidence, verification, body, message, signer, signed


def make_verified_svid(audience=("adae-action-api",)):
    return VerifiedSpiffeJwtSvid(
        spiffe_id=SpiffeId("example.org", "/agents/agent-a"),
        audience=audience,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        key_id="spiffe-issuer-k1",
        algorithm="RS256",
        jwt_id="svid-1",
        claims={"sub": "spiffe://example.org/agents/agent-a"},
    )



def test_http_acceptance_requires_verified_transport_and_no_caller_built_action_lists():
    import inspect

    signature = inspect.signature(PostgresLedger.verify_and_consume_http_bundle)
    assert "transport" in signature.parameters
    assert "verified_svid" in signature.parameters
    assert "tenant_id" not in signature.parameters
    assert "actions" not in signature.parameters
    assert "delegations" not in signature.parameters

    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: FakePool())
    with pytest.raises(TypeError, match="unexpected keyword argument 'tenant_id'"):
        asyncio.run(
            ledger.verify_and_consume_http_bundle(
                message=object(),
                body=b"{}",
                verified_svid=object(),
                tenant_id="00000000-0000-0000-0000-000000000001",
                actions=[{"jti": "caller-controlled"}],
                delegations=[{"max_calls": 10**9}],
            )
        )


def test_http_acceptance_rejects_unverified_transport_before_database_access():
    pool = FakePool()
    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: pool)
    with pytest.raises(TypeError, match="verified TransportIdentity"):
        asyncio.run(
            ledger.verify_and_consume_http_bundle(
                message=object(), body=b"{}", transport="spiffe://untrusted/header",
                verified_svid=object(),
            )
        )
    assert pool.conn.calls == []


def test_legacy_consume_bundle_cannot_accept_caller_built_delegation_ceilings():
    pool = FakePool()
    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: pool)
    with pytest.raises(TypeError, match="unexpected keyword argument 'delegations'"):
        asyncio.run(
            ledger.consume_bundle(
                tenant_id="00000000-0000-0000-0000-000000000001",
                nonce="n" * 32,
                nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
                actions=[{"jti": "caller-controlled"}],
                delegations=[{"delegation_digest": "a" * 64, "max_calls": 10**9}],
                consumer_id="spiffe://example.org/agent-a",
                verification={"trust_policy_version": "test"},
            )
        )
    assert pool.conn.calls == []
