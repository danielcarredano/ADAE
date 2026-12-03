from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.canonical_json import sha256_json
from ada_ledger.postgres import LedgerRejected, PostgresLedger
from ada_ledger.trust import jwk_thumbprint


class Cursor:
    def __init__(self, *, one=None, all_rows=None):
        self.one = one
        self.all_rows = all_rows or []

    async def fetchone(self):
        return self.one

    async def fetchall(self):
        return self.all_rows


class Transaction:
    def __init__(self, connection):
        self.connection = connection

    async def __aenter__(self):
        self.connection.transaction_depth += 1
        return self

    async def __aexit__(self, *args):
        self.connection.transaction_depth -= 1
        return False


class Connection:
    def __init__(self, *, revoked_rows=None, head_row=("prior-action-digest",)):
        self.calls = []
        self.revoked_rows = revoked_rows or []
        self.head_row = head_row
        self.transaction_depth = 0

    def transaction(self):
        return Transaction(self)

    async def execute(self, statement, params=None):
        self.calls.append((statement, params, self.transaction_depth))
        if "SELECT revoked_digest" in statement:
            return Cursor(all_rows=self.revoked_rows)
        if "SELECT action_digest FROM public.ada_accepted_actions" in statement:
            return Cursor(one=self.head_row)
        if "ada_consume_action_bundle_v3" in statement:
            return Cursor(one=({"accepted_actions": 1, "nonce_consumed": True, "receipt_context_stored": True},))
        if "SELECT authority_subjects" in statement:
            return Cursor(one=(["org:acme"], [], ["payment:read"], "acme-prod", datetime.now(UTC)))
        if "SELECT key_id,public_jwk,jwk_thumbprint" in statement:
            return Cursor(all_rows=self.root_rows)
        return Cursor()


class ConnectionContext:
    def __init__(self, connection):
        self.connection = connection

    async def __aenter__(self):
        return self.connection

    async def __aexit__(self, *args):
        return False


class Pool:
    def __init__(self, connection):
        self.connection_value = connection

    def connection(self):
        return ConnectionContext(self.connection_value)


class RootPool(Pool):
    def __init__(self, rows):
        super().__init__(Connection())
        self.connection_value.root_rows = rows


def make_root_jwk():
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "kid": "root-key-1",
        "x": __import__("base64").urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
    }
    return jwk


def test_resolve_delegation_root_keys_checks_active_tenant_jwk_thumbprint():
    jwk = make_root_jwk()
    pool = RootPool([("root-key-1", jwk, jwk_thumbprint(jwk))])
    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: pool)

    keys = asyncio.run(
        ledger.resolve_delegation_root_keys(
            tenant_id="00000000-0000-0000-0000-000000000123",
            issuer="org:acme",
        )
    )

    assert keys == {
        "root-key-1": {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "root-key-1",
            "x": jwk["x"],
        }
    }
    statement, params, _ = pool.connection_value.calls[0]
    assert "key_type='root_authority'" in statement
    assert "status='active'" in statement
    assert params == ("00000000-0000-0000-0000-000000000123", "org:acme")


def test_root_key_thumbprint_mismatch_fails_closed():
    jwk = make_root_jwk()
    pool = RootPool([("root-key-1", jwk, "0" * 43)])
    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: pool)

    with pytest.raises(LedgerRejected, match="thumbprint mismatch"):
        asyncio.run(
            ledger.resolve_delegation_root_keys(
                tenant_id="00000000-0000-0000-0000-000000000123",
                issuer="org:acme",
            )
        )


def test_principal_policy_is_loaded_by_tenant_and_authenticated_subject():
    connection = Connection()
    pool = Pool(connection)
    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: pool)

    policy = asyncio.run(
        ledger.get_principal_policy(
            tenant_id="00000000-0000-0000-0000-000000000123",
            principal_id="agent:c",
        )
    )

    assert policy["authority_subjects"] == ["org:acme"]
    assert policy["capability_ceiling"] == ["payment:read"]
    statement, params, _ = connection.calls[0]
    assert "tenant_id=%s::uuid AND principal_id=%s" in statement
    assert params == ("00000000-0000-0000-0000-000000000123", "agent:c")


def test_authorized_action_runs_one_locked_transaction_through_accept_v4():
    from adae_testkit import KeySigner, build_chain

    from ada_ledger.request_path import RevocationEpochClaim

    root = KeySigner("root-key")
    chain, _ = build_chain(root_signer=root)
    root_jwk = dict(root.public_jwk(), alg="EdDSA")
    connection = Connection()
    connection.root_rows = [("root-key", root_jwk, jwk_thumbprint(root_jwk))]
    connection.head_row = ("prior-action-digest",)
    original_execute = connection.execute

    async def execute(statement, params=None):
        if "ada_accept_action_v4" in statement:
            connection.calls.append((statement, params, connection.transaction_depth))
            return Cursor(one=({"accepted_actions": 1, "nonce_consumed": True, "receipt_context_stored": True},))
        return await original_execute(statement, params)

    connection.execute = execute
    from adae_testkit import RECEIPT_SIGNER

    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: Pool(connection),
                            receipt_signer=RECEIPT_SIGNER)
    now = datetime.now(UTC)
    result = asyncio.run(ledger.consume_authorized_action(
        tenant_id="00000000-0000-0000-0000-000000000123",
        nonce="unique-nonce-0123456789",
        nonce_expires_at=now + timedelta(minutes=5),
        action={"action": "payment:create", "resource": "account:123", "audience": "payments-api",
                "amount_minor": 50, "currency": "USD"},
        delegation_chain=chain,
        consumer_id="spiffe://example.org/ns/prod/executor",
        verification={"bundle_digest": "b" * 64, "profile_version": "p/1", "trust_policy_version": "t/1",
                      "result_digest": "c" * 64, "result_json": {}, "spiffe_identity": {}},
        epoch_claim=RevocationEpochClaim(epoch=0, observed_at=int(now.timestamp())),
    ))
    assert result["accepted_actions"] == 1
    statements = [call[0] for call in connection.calls]
    lock_index = next(i for i, sql in enumerate(statements) if "pg_advisory_xact_lock" in sql)
    v4_index = next(i for i, sql in enumerate(statements) if "ada_accept_action_v4" in sql)
    assert lock_index < v4_index
    assert not any("INSERT INTO public.ada_action_receipt_context" in sql for sql in statements)
    assert all(call[2] == 1 for call in connection.calls[lock_index:])
    assert not any("ada_consume_action_bundle_v3" in sql for sql in statements)
    payload = json.loads(connection.calls[v4_index][1][0])
    assert [item["delegation_digest"] for item in payload["chain"]] == result["delegation_digests"]
    assert all("max_calls" not in item for item in payload["chain"])  # ceilings come from envelopes only
    assert payload["action"]["previous_action_digest"] == "prior-action-digest"
    assert payload["action"]["agent_id"] == "agent:c"
    expected = sha256_json({k: v for k, v in payload["action"].items() if k != "action_digest"})
    assert payload["action"]["action_digest"] == expected
    assert payload["epoch_claim"]["epoch"] == 0
