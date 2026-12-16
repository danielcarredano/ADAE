"""Item 6: cross-organization responsibility statements (COSE_Sign, dual-signed; legacy wire profile adae-liability-statement/1)."""
from __future__ import annotations

import asyncio
import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from adae_testkit import KeySigner, build_chain

from ada_ledger.cross_org_responsibility import (
    ResponsibilityStatementError,
    Tagged,
    _b64,
    _unb64,
    cbor_decode,
    cbor_encode,
    sign_responsibility_statement,
    statement_payload,
    terms_digest,
    verify_responsibility_statement,
)
from ada_ledger.delegation import delegation_digest
from ada_ledger.trust import jwk_thumbprint

TENANT = "00000000-0000-0000-0000-0000000000dd"
NOW = int(datetime.now(UTC).timestamp())
TERMS = terms_digest(b"ADAE inter-org delegation terms v1 (template; requires legal review)")
ACME, GLOBEX = KeySigner("acme-org-key"), KeySigner("globex-org-key")


def make(chain, hop=1, *, delegator=ACME, delegatee=GLOBEX, **overrides):
    p = chain[hop]["payload"]
    payload = statement_payload(
        tenant_id=TENANT, hop_index=hop, hop_digest=delegation_digest(chain[hop]),
        delegator={"principal": p["issuer"], "organization_id": "acme", "key_thumbprint": jwk_thumbprint(delegator.public_jwk())},
        delegatee={"principal": p["delegatee"], "organization_id": "globex", "key_thumbprint": jwk_thumbprint(delegatee.public_jwk())},
        terms_id="adae-interorg", terms_version="1.0", terms_digest_hex=TERMS, liability_cap_minor=100_000,
        currency="USD", jurisdiction="US-DE", effective_at=NOW - 60, expires_at=NOW + 3600,
    )
    payload.update(overrides)
    return sign_responsibility_statement(payload, delegator_signer=delegator, delegatee_signer=delegatee)


def verify(statement, chain, hop=1, **overrides):
    p = chain[hop]["payload"]
    kwargs = {
        "tenant_id": TENANT, "hop_index": hop, "hop_digest": delegation_digest(chain[hop]),
        "delegator_principal": p["issuer"], "delegatee_principal": p["delegatee"], "delegator_org": "acme",
        "delegatee_org": "globex", "delegator_org_keys": {ACME.kid: ACME.public_jwk()},
        "delegatee_org_keys": {GLOBEX.kid: GLOBEX.public_jwk()}, "registered_terms": {("adae-interorg", "1.0"): TERMS},
        "currency": "USD", "now": NOW,
    }
    kwargs.update(overrides)
    return verify_responsibility_statement(statement, **kwargs)


def test_deterministic_cbor_round_trip_and_rejections():
    value = Tagged(98, [b"\x01", {}, b"payload", [[cbor_encode({1: -8, 4: b"k"}), {}, b"s" * 64]]])
    assert cbor_decode(cbor_encode(value)) == value
    with pytest.raises(ResponsibilityStatementError):
        cbor_decode(b"\x9f\x01\xff")  # indefinite length
    with pytest.raises(ResponsibilityStatementError):
        cbor_decode(bytes([0xA2, 0x02, 0x00, 0x01, 0x00]))  # unsorted map keys
    with pytest.raises(ResponsibilityStatementError):
        cbor_decode(bytes([0x18, 0x05]))  # non-minimal integer
    with pytest.raises(ResponsibilityStatementError):
        cbor_decode(cbor_encode(1) + b"\x00")


def test_valid_dual_signed_statement_verifies_and_binds_the_hop():
    chain, _ = build_chain()
    verified = verify(make(chain), chain)
    assert verified.hop_digest == delegation_digest(chain[1])
    assert json.loads(verified.payload_text)["terms"]["digest"] == TERMS


def test_missing_second_signature_is_rejected():
    chain, _ = build_chain()
    raw = cbor_decode(_unb64(make(chain)))
    raw.value[3] = raw.value[3][:1]
    with pytest.raises(ResponsibilityStatementError, match="exactly two signatures"):
        verify(_b64(cbor_encode(raw)), chain)


@pytest.mark.parametrize("case", ["same_org_key_twice", "wrong_hop", "unregistered_terms", "expired", "wrong_party",
                                  "tampered_payload", "foreign_key", "currency", "swapped_order"])
def test_statement_adversarial_cases(case):
    chain, _ = build_chain()
    if case == "same_org_key_twice":
        statement, extra = make(chain, delegatee=ACME), {"delegatee_org_keys": {ACME.kid: ACME.public_jwk()}}
    elif case == "wrong_hop":
        statement, extra = make(chain, hop=2), {}
    elif case == "unregistered_terms":
        statement, extra = make(chain), {"registered_terms": {("adae-interorg", "1.0"): "0" * 64}}
    elif case == "expired":
        statement, extra = make(chain, expires_at=NOW - 1), {}
    elif case == "wrong_party":
        statement, extra = make(chain), {"delegatee_principal": "agent:mallory"}
    elif case == "tampered_payload":
        raw = cbor_decode(_unb64(make(chain)))
        raw.value[2] = raw.value[2].replace(b"100000", b"999999")
        statement, extra = _b64(cbor_encode(raw)), {}
    elif case == "foreign_key":
        statement, extra = make(chain, delegatee=KeySigner("globex-org-key")), {}
    elif case == "currency":
        statement, extra = make(chain, currency="EUR"), {}
    else:
        raw = cbor_decode(_unb64(make(chain)))
        raw.value[3] = raw.value[3][::-1]
        statement, extra = _b64(cbor_encode(raw)), {}
    with pytest.raises(ResponsibilityStatementError):
        verify(statement, chain, **extra)


DSN = os.getenv("ADA_TEST_DATABASE_URL")


@pytest.mark.skipif(not DSN or not os.getenv("ADA_TEST_BASE_DATABASE_URL"), reason="needs PostgreSQL")
def test_cross_org_hop_requires_a_logged_dual_signed_statement():
    import psycopg
    from adae_testkit import (
        RECEIPT_SIGNER,
        ack_all,
        add_principal_policy,
        add_trust_anchor,
        new_tenant,
        register_consumer,
        verification_record,
    )

    from ada_ledger.canonical_json import canonicalize_json
    from ada_ledger.postgres import PostgresLedger
    from ada_ledger.request_path import RequestDenied

    tenant = new_tenant(DSN)
    root = KeySigner("root-key")
    add_trust_anchor(DSN, tenant, key_type="root_authority", subject="org:acme", jwk=root.public_jwk())
    add_trust_anchor(DSN, tenant, key_type="organization", subject="acme", jwk=ACME.public_jwk())
    add_trust_anchor(DSN, tenant, key_type="organization", subject="globex", jwk=GLOBEX.public_jwk())
    for principal, org in (("org:acme", "acme"), ("agent:a", "acme"), ("agent:b", "globex"), ("agent:c", "globex")):
        add_principal_policy(DSN, tenant, principal, authorities=["org:acme"], capabilities=["payment:create"], organization_id=org)
    with psycopg.connect(DSN) as conn:
        conn.execute("INSERT INTO public.ada_liability_terms(tenant_id,terms_id,terms_version,terms_digest) VALUES(%s,'adae-interorg','1.0',%s)",
                     (tenant, TERMS))
    chain, _ = build_chain(root_signer=root)
    global TENANT
    saved, TENANT = TENANT, tenant
    try:
        statement = make(chain)
        one_org = make(chain, delegatee=ACME)
    finally:
        TENANT = saved
    consumer = "spiffe://example.org/ns/prod/adae-executor"

    async def run():
        ledger = PostgresLedger(DSN, receipt_signer=RECEIPT_SIGNER, min_size=1, max_size=3)
        await ledger.open()
        try:
            ack = await register_consumer(ledger, tenant, consumer)

            async def accept(statements=()):
                await ack_all(ledger, tenant, consumer, ack)
                return await ledger.accept_request(
                    tenant_id=tenant, consumer_id=consumer, delegation_chain=chain,
                    action={"action": "payment:create", "resource": "account:123", "audience": "payments-api"},
                    verification=verification_record(tenant, consumer), nonce=uuid.uuid4().hex,
                    nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
                    epoch_claim=await ledger.get_revocation_epoch(tenant_id=tenant), liability_statements=statements)

            with pytest.raises(RequestDenied) as exc:
                await accept()
            assert exc.value.reason == "liability_statement_required"
            with pytest.raises(RequestDenied) as exc:
                await accept([one_org])
            assert exc.value.reason == "liability_statement_invalid"
            first = await accept([statement])
            assert first["cross_org_hops"] == 1
            second = await accept([statement])
            assert second["cross_org_hops"] == 1
            # Bypassing Python: the RPC itself refuses a cross-org chain without a statement.
            items = [{"delegation_digest": delegation_digest(e), "envelope_canonical": canonicalize_json(e).decode()} for e in chain]
            epoch = await ledger.get_revocation_epoch(tenant_id=tenant)
            request = {"tenant_id": tenant, "nonce": uuid.uuid4().hex,
                       "nonce_expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(), "consumer_id": consumer,
                       "action": {"jti": uuid.uuid4().hex, "action_digest": "a" * 64, "agent_id": "agent:c",
                                  "delegation_digest": items[-1]["delegation_digest"], "previous_action_digest": second["action_digest"],
                                  "action": "payment:create", "resource": "account:123", "audience": "payments-api"},
                       "chain": items, "verification": verification_record(tenant, consumer), "epoch_claim": epoch.as_json()}
            with psycopg.connect(DSN) as conn, pytest.raises(psycopg.errors.RaiseException, match="liability_statement_required"):
                conn.execute("SELECT public.ada_accept_action_v4(%s::jsonb)", (json.dumps(request),))
        finally:
            await ledger.close()

    asyncio.run(run())
    with psycopg.connect(DSN) as conn:
        rows = conn.execute("SELECT hop_index,delegator_org,delegatee_org,terms_digest FROM public.ada_liability_statements WHERE tenant_id=%s",
                            (tenant,)).fetchall()
        kinds = [r[0] for r in conn.execute("SELECT leaf_kind FROM public.ada_merkle_leaf_texts WHERE tenant_id=%s ORDER BY leaf_index",
                                            (tenant,)).fetchall()]
    assert rows == [(1, "acme", "globex", TERMS)]
    assert kinds == ["adae-liability-statement", "adae-action-receipt", "adae-action-receipt"]


def test_legacy_liability_names_are_aliases_and_wire_profile_is_frozen():
    import ada_ledger
    from ada_ledger import cross_org_responsibility as current
    from ada_ledger import liability as legacy

    # The 0.21 import path and names keep working and are the same objects.
    assert legacy.LiabilityStatementError is current.ResponsibilityStatementError
    assert legacy.VerifiedLiabilityStatement is current.VerifiedResponsibilityStatement
    assert legacy.sign_liability_statement is current.sign_responsibility_statement
    assert legacy.verify_liability_statement is current.verify_responsibility_statement
    assert ada_ledger.LiabilityStatementError is ada_ledger.ResponsibilityStatementError
    # The signed wire identifiers are unchanged so published vectors and stored statements stay valid.
    assert current.PROFILE == "adae-liability-statement/1"
    assert current.CONTENT_TYPE == "application/vnd.adae.liability-statement+json"
