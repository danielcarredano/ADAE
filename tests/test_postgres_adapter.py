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

    async def accept_request(self, **kwargs):
        self.captured = kwargs
        return {"accepted_actions": 1, "nonce_consumed": True}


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


TENANT_ID = "00000000-0000-0000-0000-000000000001"
SIGNED_ACTION = {"action": "payment:create", "resource": "account:123", "audience": "payments-api"}
SIGNED_CHAIN = [{"payload": {"issuer": "org:acme"}, "signature": "sig"}]


def make_signed_bundle(document=None):
    payload = document or {
        "tenant_id": TENANT_ID,
        "action": SIGNED_ACTION,
        "delegation_chain": SIGNED_CHAIN,
        "verification": {"policy_version": "v1"},
        "revocation_epoch": {"epoch": 3, "observed_at": int(datetime.now(UTC).timestamp())},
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
    return body, message, signer, signed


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


def test_verified_http_bundle_routes_the_signed_chain_through_the_hardened_path():
    body, message, signer, signed = make_signed_bundle()
    ledger = CapturingLedger(
        "postgresql://test", pool_factory=lambda *a, **k: FakePool(),
        public_keys={signer.key_id: signer.public},
    )
    result = asyncio.run(ledger.verify_and_consume_http_bundle(
        message=message, body=body, verified_svid=make_verified_svid(), tenant_id=TENANT_ID,
    ))
    assert result["accepted_actions"] == 1
    captured = ledger.captured
    assert captured["nonce"] == signed.nonce
    assert captured["nonce_expires_at"].timestamp() == signed.expires
    assert captured["delegation_chain"] == SIGNED_CHAIN
    assert captured["action"] == SIGNED_ACTION
    assert captured["epoch_claim"].epoch == 3
    assert captured["consumer_id"] == "spiffe://example.org/agents/agent-a"
    assert captured["verification"]["http_signature"]["key_id"] == signer.key_id
    assert captured["verification"]["http_signature"]["body_sha256"] == signed.body_sha256
    assert captured["verification"]["spiffe_identity"]["spiffe_id"] == "spiffe://example.org/agents/agent-a"
    assert ledger.resolved_subject == (TENANT_ID, "spiffe://example.org/agents/agent-a")


def test_signed_http_body_must_have_the_exact_hardened_shape():
    legacy = {"tenant_id": TENANT_ID, "actions": [], "delegations": [{"delegation_digest": "x", "max_calls": None}],
              "evidence": [], "verification": {}}
    body, message, signer, _ = make_signed_bundle(legacy)
    ledger = CapturingLedger(
        "postgresql://test", pool_factory=lambda *a, **k: FakePool(),
        public_keys={signer.key_id: signer.public},
    )
    with pytest.raises(ValueError, match="must contain exactly"):
        asyncio.run(ledger.verify_and_consume_http_bundle(
            message=message, body=body, verified_svid=make_verified_svid(), tenant_id=TENANT_ID,
        ))
    assert not hasattr(ledger, "captured")


def test_signed_http_body_for_another_tenant_is_rejected():
    body, message, signer, _ = make_signed_bundle()
    ledger = CapturingLedger(
        "postgresql://test", pool_factory=lambda *a, **k: FakePool(),
        public_keys={signer.key_id: signer.public},
    )
    with pytest.raises(LedgerRejected, match="different tenant"):
        asyncio.run(ledger.verify_and_consume_http_bundle(
            message=message, body=body, verified_svid=make_verified_svid(),
            tenant_id="00000000-0000-0000-0000-000000000002",
        ))


def test_verified_svid_requires_single_service_specific_audience():
    body, message, signer, _ = make_signed_bundle()
    ledger = CapturingLedger(
        "postgresql://test", pool_factory=lambda *a, **k: FakePool(),
        public_keys={signer.key_id: signer.public},
    )
    with pytest.raises(LedgerRejected, match="only the ADAE action API audience"):
        asyncio.run(ledger.verify_and_consume_http_bundle(
            message=message, body=body,
            verified_svid=make_verified_svid(("adae-action-api", "other-service")),
            tenant_id=TENANT_ID,
        ))
    assert not hasattr(ledger, "resolved_subject")


def test_consume_bundle_requires_exactly_one_action_and_signed_envelopes():
    ledger = CapturingLedger("postgresql://test", pool_factory=lambda *a, **k: FakePool())
    with pytest.raises(ValueError, match="exactly one action"):
        asyncio.run(ledger.consume_bundle(
            tenant_id=TENANT_ID, nonce="n" * 32, nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
            actions=[SIGNED_ACTION, SIGNED_ACTION], delegation_chain=SIGNED_CHAIN,
            consumer_id="spiffe://example.org/agent-a", verification={}, epoch_claim=None,
        ))
    asyncio.run(ledger.consume_bundle(
        tenant_id=TENANT_ID, nonce="n" * 32, nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
        actions=[SIGNED_ACTION], delegation_chain=SIGNED_CHAIN,
        consumer_id="spiffe://example.org/agent-a", verification={}, epoch_claim=None,
    ))
    assert ledger.captured["delegation_chain"] == SIGNED_CHAIN


def test_low_level_acceptance_api_no_longer_accepts_caller_ceilings():
    import inspect

    for method in (PostgresLedger.consume_bundle, PostgresLedger.consume_authorized_action):
        parameters = inspect.signature(method).parameters
        assert "delegations" not in parameters and "revoked_digests" not in parameters
        assert "delegation_chain" in parameters and "epoch_claim" in parameters
