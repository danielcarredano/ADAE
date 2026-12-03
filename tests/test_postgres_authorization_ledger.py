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
            return Cursor(one=({"accepted_actions": 1, "nonce_consumed": True},))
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


def test_atomic_authorized_action_checks_revocation_under_tenant_lock_then_consumes():
    connection = Connection()
    pool = Pool(connection)
    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: pool)
    now = datetime.now(UTC)
    action = {
        "jti": "action-jti",
        "agent_id": "agent:c",
        "delegation_digest": "a" * 64,
        "amount_minor": 50,
        "currency": "USD",
    }
    result = asyncio.run(
        ledger.consume_authorized_action(
            tenant_id="00000000-0000-0000-0000-000000000123",
            nonce="unique-nonce-0123456789",
            nonce_expires_at=now + timedelta(minutes=5),
            action=action,
            delegations=[{"delegation_digest": "a" * 64, "max_calls": 3, "max_spend_minor": 500, "currency": "USD"}],
            consumer_id="spiffe://example.org/ns/prod/executor",
            revoked_digests=["a" * 64],
            verification={
                "bundle_digest": "b" * 64,
                "profile_version": "profile/1",
                "trust_policy_version": "policy/1",
                "result_digest": "c" * 64,
                "result_json": {},
                "spiffe_identity": {
                    "spiffe_id": "spiffe://example.org/ns/prod/executor",
                    "svid_expires_at": int((now + timedelta(hours=1)).timestamp()),
                    "svid_audience": ["adae-mcp-executor"],
                },
            },
        )
    )

    assert result["accepted_actions"] == 1
    assert len(connection.calls) == 5
    lock_sql, _lock_params, lock_tx = connection.calls[0]
    revoke_sql, revoke_params, revoke_tx = connection.calls[1]
    head_sql, head_params, head_tx = connection.calls[2]
    consume_sql, consume_params, consume_tx = connection.calls[3]
    receipt_sql, receipt_params, receipt_tx = connection.calls[4]
    assert "pg_advisory_xact_lock" in lock_sql
    assert "ada-revocation-epoch" in lock_sql
    assert lock_tx == revoke_tx == head_tx == consume_tx == 1
    assert "ada_revocation_events" in revoke_sql
    assert revoke_params == (
        "00000000-0000-0000-0000-000000000123",
        ["a" * 64],
        "00000000-0000-0000-0000-000000000123",
        ["a" * 64],
    )
    assert "ORDER BY sequence_id DESC" in head_sql
    assert head_params == (
        "00000000-0000-0000-0000-000000000123",
        "agent:c",
        "a" * 64,
    )
    assert "ada_consume_action_bundle_v3" in consume_sql
    stored_action = json.loads(consume_params[3])[0]
    assert stored_action["previous_action_digest"] == "prior-action-digest"
    expected_action_digest = sha256_json({key: value for key, value in stored_action.items() if key != "action_digest"})
    assert stored_action["action_digest"] == expected_action_digest
    assert stored_action["parameters"] == {}
    assert stored_action["parameters_digest"] == sha256_json({})
    assert "ada_store_action_receipt_context_v1" in receipt_sql
    assert receipt_tx == 1
    stored_receipt_action = json.loads(receipt_params[3])
    assert stored_receipt_action["action_digest"] == stored_action["action_digest"]
    assert json.loads(receipt_params[4]) == {}
    assert receipt_params[5] == sha256_json({})


def test_atomic_authorized_action_stops_before_receipt_if_revocation_found():
    connection = Connection(revoked_rows=[("a" * 64,)])
    pool = Pool(connection)
    ledger = PostgresLedger("postgresql://test", pool_factory=lambda *a, **k: pool)
    now = datetime.now(UTC)

    with pytest.raises(LedgerRejected, match="delegation nodes are revoked"):
        asyncio.run(
            ledger.consume_authorized_action(
                tenant_id="00000000-0000-0000-0000-000000000123",
                nonce="unique-nonce-0123456789",
                nonce_expires_at=now + timedelta(minutes=5),
                action={"jti": "jti", "agent_id": "agent:c", "delegation_digest": "a" * 64},
                delegations=[{"delegation_digest": "a" * 64}],
                consumer_id="spiffe://example.org/ns/prod/executor",
                revoked_digests=["a" * 64],
                verification={"spiffe_identity": {}},
            )
        )

    assert len(connection.calls) == 2
    assert "pg_advisory_xact_lock" in connection.calls[0][0]
    assert "ada_revocation_events" in connection.calls[1][0]
