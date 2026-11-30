from __future__ import annotations

import base64
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.responsibility import (
    ResponsibilityBindingError,
    sign_responsibility_record,
    verify_responsibility_record,
)

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
EXP = 1796043600
TENANT = "tenant-1"
AUTHORITY = "sha256:" + "a" * 64
TERMS = "sha256:" + "b" * 64
TERMS_VERSION = "2026-11-v3"


def jwk(key, kid):
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "kty": "OKP", "crv": "Ed25519", "kid": kid,
        "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
    }


def delegation_payload(delegatee_key, issuer, issuer_kid, delegatee, hop, parent_digest):
    return {
        "version": "adae-delegation/1",
        "id": f"node-{hop}",
        "root_id": "root-1",
        "parent_digest": parent_digest,
        "hop": hop,
        "issuer": issuer,
        "issuer_key_id": issuer_kid,
        "delegatee": delegatee,
        "audience": ["payments-api"],
        "actions": ["payment:read"],
        "resources": ["account:123"],
        "not_before": int(NOW.timestamp()) - 100,
        "expires_at": EXP,
        "max_hops": 4,
        "max_calls": 10,
        "max_spend_minor": 1000,
        "currency": "USD",
        "delegatee_signing_key": delegatee_key,
    }


def fixture():
    root_private = Ed25519PrivateKey.generate()
    delegator_private = Ed25519PrivateKey.generate()
    delegatee_private = Ed25519PrivateKey.generate()
    root_jwk = jwk(root_private, "root-key")
    delegator_jwk = jwk(delegator_private, "alice-key")
    delegatee_jwk = jwk(delegatee_private, "bob-key")

    root = sign_delegation(
        delegation_payload(delegator_jwk, "org:acme", "root-key", "agent:alice", 0, None),
        root_private,
    )
    child = sign_delegation(
        delegation_payload(
            delegatee_jwk, "agent:alice", "alice-key", "agent:bob", 1,
            delegation_digest(root),
        ),
        delegator_private,
    )
    chain = [root, child]
    statement = {
        "profile": "adae-responsibility-statement/1",
        "record_id": "responsibility-1",
        "tenant_id": TENANT,
        "delegation_digest": delegation_digest(child),
        "delegator_principal": "agent:alice",
        "delegatee_principal": "agent:bob",
        "authority_basis_digest": AUTHORITY,
        "terms_digest": TERMS,
        "terms_version": TERMS_VERSION,
        "permitted_actions": ["payment:read"],
        "prohibited_actions": ["payment:delete"],
        "resources": ["account:123"],
        "obligations": ["retain execution evidence"],
        "valid_from": int(NOW.timestamp()) - 50,
        "valid_until": EXP,
    }
    keys = {
        "agent:alice": {"alice-key": delegator_jwk},
        "agent:bob": {"bob-key": delegatee_jwk},
    }
    record = sign_responsibility_record(
        statement,
        delegator_private_key=delegator_private,
        delegator_key_id="alice-key",
        delegatee_private_key=delegatee_private,
        delegatee_key_id="bob-key",
        accepted_at=NOW,
    )
    return record, statement, chain, root_jwk, keys, delegator_private, delegatee_private


def verify(record, chain, root_jwk, keys, **overrides):
    args = {
        "trusted_principal_keys": keys,
        "delegation_chain": chain,
        "trusted_root_keys": {"root-key": root_jwk},
        "expected_root_issuer": "org:acme",
        "expected_tenant_id": TENANT,
        "expected_audience": "payments-api",
        "expected_authority_basis_digest": AUTHORITY,
        "current_terms_digest": TERMS,
        "current_terms_version": TERMS_VERSION,
        "now": NOW,
    }
    args.update(overrides)
    return verify_responsibility_record(record, **args)


def test_dual_signed_responsibility_record_verifies_against_exact_hop():
    record, _, chain, root_jwk, keys, _, _ = fixture()
    verified = verify(record, chain, root_jwk, keys)
    assert verified.tenant_id == TENANT
    assert verified.delegator_principal == "agent:alice"
    assert verified.delegatee_principal == "agent:bob"
    assert verified.permitted_actions == ("payment:read",)
    assert verified.terms_version == TERMS_VERSION
    assert len(verified.statement_digest) == 64


@pytest.mark.parametrize("signature_kind", ["delegator", "delegatee"])
def test_either_party_signature_mismatch_fails(signature_kind):
    record, statement, chain, root_jwk, keys, delegator_private, delegatee_private = fixture()
    wrong_key = Ed25519PrivateKey.generate()
    record = dict(record)
    if signature_kind == "delegator":
        wrong = sign_responsibility_record(
            statement,
            delegator_private_key=wrong_key,
            delegator_key_id="alice-key",
            delegatee_private_key=delegatee_private,
            delegatee_key_id="bob-key",
            accepted_at=NOW,
        )
        record["delegator_signature"] = wrong["delegator_signature"]
    else:
        wrong = sign_responsibility_record(
            statement,
            delegator_private_key=delegator_private,
            delegator_key_id="alice-key",
            delegatee_private_key=wrong_key,
            delegatee_key_id="bob-key",
            accepted_at=NOW,
        )
        record["delegatee_acceptance"] = wrong["delegatee_acceptance"]
    with pytest.raises(ResponsibilityBindingError, match="signature verification failed"):
        verify(record, chain, root_jwk, keys)


def test_stale_terms_digest_or_version_fails_closed():
    record, _, chain, root_jwk, keys, _, _ = fixture()
    with pytest.raises(ResponsibilityBindingError, match="stale terms"):
        verify(record, chain, root_jwk, keys, current_terms_digest="sha256:" + "c" * 64)
    with pytest.raises(ResponsibilityBindingError, match="stale terms"):
        verify(record, chain, root_jwk, keys, current_terms_version="2026-11-v4")


def test_scope_escalation_beyond_exact_delegation_is_rejected():
    record, statement, chain, root_jwk, keys, delegator_private, delegatee_private = fixture()
    escalated = {**statement, "permitted_actions": ["payment:read", "payment:write"]}
    record = sign_responsibility_record(
        escalated,
        delegator_private_key=delegator_private,
        delegator_key_id="alice-key",
        delegatee_private_key=delegatee_private,
        delegatee_key_id="bob-key",
        accepted_at=NOW,
    )
    with pytest.raises(ResponsibilityBindingError, match="exceed delegation authority"):
        verify(record, chain, root_jwk, keys)


def test_tenant_mismatch_fails_closed():
    record, statement, chain, root_jwk, keys, delegator_private, delegatee_private = fixture()
    other_tenant = {**statement, "tenant_id": "tenant-2"}
    record = sign_responsibility_record(
        other_tenant,
        delegator_private_key=delegator_private,
        delegator_key_id="alice-key",
        delegatee_private_key=delegatee_private,
        delegatee_key_id="bob-key",
        accepted_at=NOW,
    )
    with pytest.raises(ResponsibilityBindingError, match="tenant_id mismatch"):
        verify(record, chain, root_jwk, keys)


def test_statement_cannot_claim_different_delegation_principals():
    record, statement, chain, root_jwk, keys, delegator_private, delegatee_private = fixture()
    mismatched = {**statement, "delegator_principal": "org:attacker"}
    record = sign_responsibility_record(
        mismatched,
        delegator_private_key=delegator_private,
        delegator_key_id="alice-key",
        delegatee_private_key=delegatee_private,
        delegatee_key_id="bob-key",
        accepted_at=NOW,
    )
    with pytest.raises(ResponsibilityBindingError, match="principals do not match"):
        verify(record, chain, root_jwk, keys)

