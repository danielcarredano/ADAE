"""M6: revocation authority is scoped to the revoker's delegated subtree."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from adae_testkit import KeySigner, build_chain

from ada_ledger.delegation import delegation_digest
from ada_ledger.revocation_authority import (
    RevocationScopeError,
    create_revocation_request,
    verify_revocation_request,
)
from ada_ledger.revocation_subjects import key_subject_digest, principal_subject_digest

TENANT = "00000000-0000-0000-0000-0000000000bb"


def setup():
    root = KeySigner("root-key")
    chain, signers = build_chain(root_signer=root)
    return chain, signers, {"root-key": root.public_jwk()}


def request(signer, revoker, subject_type, subject, *, authority="delegation", chain=None, tenant=TENANT, **kw):
    return create_revocation_request(
        signer=signer, tenant_id=tenant, revoker=revoker, authority=authority, subject_type=subject_type,
        subject_digest=subject, reason_code="key_compromise", scope_chain=chain, **kw)


def verify(jws, chain=None, roots=None, authority_keys=None, tenant=TENANT, now=None):
    return verify_revocation_request(
        jws, tenant_id=tenant, scope_chain=chain, trusted_root_keys=roots,
        tenant_authority_keys=authority_keys,
        tenant_authority_subjects={kid: "tenant:admin" for kid in (authority_keys or {})},
        now=now,
    )


def test_issuer_at_hop_can_revoke_its_own_subtree():
    chain, signers, roots = setup()
    # agent:a issues hop 1 with signers[1]
    for subject_type, subject in (
        ("delegation", delegation_digest(chain[1])),
        ("delegation", delegation_digest(chain[2])),
        ("principal", principal_subject_digest("agent:b")),
        ("principal", principal_subject_digest("agent:c")),
        ("agent_key", key_subject_digest(signers[2].public_jwk())),
    ):
        verified = verify(request(signers[1], "agent:a", subject_type, subject, chain=chain), chain, roots)
        assert verified.authority == "delegation" and verified.scope_hop == 1
        assert verified.subject_digest == subject


@pytest.mark.parametrize("target", ["ancestor_delegation", "own_principal", "root_issuer", "own_key"])
def test_issuer_cannot_revoke_ancestors_or_itself(target):
    chain, signers, roots = setup()
    subject_type, subject = {
        "ancestor_delegation": ("delegation", delegation_digest(chain[0])),
        "own_principal": ("principal", principal_subject_digest("agent:a")),
        "root_issuer": ("principal", principal_subject_digest("org:acme")),
        "own_key": ("agent_key", key_subject_digest(signers[1].public_jwk())),
    }[target]
    with pytest.raises(RevocationScopeError, match="outside the revoker"):
        verify(request(signers[1], "agent:a", subject_type, subject, chain=chain), chain, roots)


def test_delegation_authority_cannot_revoke_workloads_or_executors():
    chain, signers, roots = setup()
    for subject_type in ("workload", "executor", "certificate", "executor_key"):
        with pytest.raises(RevocationScopeError, match="only the tenant"):
            verify(request(signers[1], "agent:a", subject_type, "1" * 64, chain=chain), chain, roots)


def test_wrong_key_foreign_chain_tampered_scope_and_cross_tenant_are_rejected():
    chain, signers, roots = setup()
    subject = delegation_digest(chain[2])
    with pytest.raises(RevocationScopeError, match="delegated key"):  # agent:b's key claiming to be agent:a
        verify(request(signers[2], "agent:a", "delegation", subject, chain=chain), chain, roots)
    other_chain, other_signers = build_chain(root_signer=KeySigner("root-key"))
    with pytest.raises(RevocationScopeError, match="does not verify"):
        verify(request(other_signers[1], "agent:a", "delegation", subject, chain=other_chain), other_chain, roots)
    jws = request(signers[1], "agent:a", "delegation", subject, chain=chain)
    with pytest.raises(RevocationScopeError, match="does not match"):
        verify(jws, chain[:2], roots)
    with pytest.raises(RevocationScopeError, match="another tenant"):
        verify(jws, chain, roots, tenant="00000000-0000-0000-0000-0000000000cc")
    with pytest.raises(RevocationScopeError, match="expired"):
        verify(jws, chain, roots, now=datetime.now(UTC) + timedelta(hours=1))
    head, body, sig = jws.split(".")
    with pytest.raises(RevocationScopeError):
        verify(f"{head}.{body}.{'A' * len(sig)}", chain, roots)
    none_header = "eyJhbGciOiJub25lIiwia2lkIjoieCIsInR5cCI6ImFkYWUtcmV2b2NhdGlvbi1yZXF1ZXN0K2p3cyJ9"
    with pytest.raises(RevocationScopeError):
        verify(f"{none_header}.{body}.{sig}", chain, roots)


def test_tenant_authority_can_revoke_any_subject_and_needs_a_registered_key():
    authority = KeySigner("tenant-revoker")
    for subject_type in ("workload", "executor", "delegation", "principal", "certificate"):
        jws = request(authority, "tenant:admin", subject_type, "2" * 64, authority="tenant")
        assert verify(jws, authority_keys={"tenant-revoker": authority.public_jwk()}).authority == "tenant"
    with pytest.raises(RevocationScopeError, match="signature did not verify"):  # same kid, attacker key
        verify(request(KeySigner("tenant-revoker"), "tenant:admin", "workload", "2" * 64, authority="tenant"),
               authority_keys={"tenant-revoker": authority.public_jwk()})


DSN = os.getenv("ADA_TEST_DATABASE_URL")


@pytest.mark.skipif(not DSN or not os.getenv("ADA_TEST_BASE_DATABASE_URL"), reason="needs PostgreSQL")
def test_scoped_revocation_is_recorded_with_its_authority_and_blocks_the_subtree():
    import psycopg
    from adae_testkit import (
        RECEIPT_SIGNER,
        ack_all,
        add_trust_anchor,
        new_tenant,
        register_consumer,
        verification_record,
    )

    from ada_ledger.postgres import LedgerRejected, PostgresLedger, ReplayDetected
    from ada_ledger.revocation_authority import RevocationScopeError as ScopeError
    from ada_ledger.revocation_delivery import verify_revocation_epoch_chain

    async def run():
        ledger = PostgresLedger(DSN, receipt_signer=RECEIPT_SIGNER, min_size=1, max_size=3)
        await ledger.open()
        try:
            tenant = new_tenant(DSN)
            root = KeySigner("root-key")
            add_trust_anchor(DSN, tenant, key_type="root_authority", subject="org:acme", jwk=root.public_jwk())
            admin = KeySigner("tenant-revoker")
            add_trust_anchor(DSN, tenant, key_type="revocation_authority", subject="tenant:admin", jwk=admin.public_jwk())
            # The SQL append function independently rejects a signed issuer label
            # that does not equal the active authority anchor's registered subject.
            signed_request = "opaque-unverified-request-for-database-boundary-test"
            with psycopg.connect(DSN) as conn:
                thumbprint = conn.execute(
                    "SELECT jwk_thumbprint FROM public.ada_trust_anchors WHERE tenant_id=%s AND key_id=%s",
                    (tenant, admin.kid),
                ).fetchone()[0]
                mismatch_authorization = {
                    "tenant_id": tenant,
                    "event_digest": hashlib.sha256(signed_request.encode("ascii")).hexdigest(),
                    "jti": "database-subject-mismatch-001",
                    "subject_type": "workload",
                    "subject_digest": "a" * 64,
                    "authority": "tenant",
                    "revoker": "tenant:spoof",
                    "revoker_key_id": admin.kid,
                    "revoker_key_thumbprint": thumbprint,
                    "reason_code": "key_compromise",
                    "effective_at": int(datetime.now(UTC).timestamp()),
                    "scope_chain_digest": None,
                    "scope_hop": None,
                }
                with pytest.raises(psycopg.Error):
                    conn.execute(
                        "SELECT public.ada_append_authorized_revocation_v1(%s::uuid,%s,%s::jsonb,%s)",
                        (tenant, 0, json.dumps(mismatch_authorization), signed_request),
                    )
            consumer = "spiffe://example.org/ns/prod/adae-executor"
            ack = await register_consumer(ledger, tenant, consumer)
            chain, signers = build_chain(root_signer=root)

            async def accept():
                await ack_all(ledger, tenant, consumer, ack)
                return await ledger.accept_request(
                    tenant_id=tenant, consumer_id=consumer, delegation_chain=chain,
                    action={"action": "payment:create", "resource": "account:123", "audience": "payments-api"},
                    verification=verification_record(tenant, consumer), nonce=uuid.uuid4().hex,
                    nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
                    epoch_claim=await ledger.get_revocation_epoch(tenant_id=tenant))

            await accept()
            with pytest.raises(ScopeError):  # agent:b may not revoke its ancestor hop
                await ledger.append_scoped_revocation(
                    tenant_id=tenant, scope_chain=chain,
                    signed_request=request(signers[2], "agent:b", "delegation", delegation_digest(chain[0]),
                                           chain=chain, tenant=tenant))
            jws = request(signers[1], "agent:a", "principal", principal_subject_digest("agent:c"),
                          chain=chain, tenant=tenant)
            event = await ledger.append_scoped_revocation(tenant_id=tenant, scope_chain=chain, signed_request=jws)
            assert event["epoch"] == 1
            snapshot = await ledger.get_revocation_epoch_chain(tenant_id=tenant)
            assert set(snapshot.as_json()) == {"tenant_id", "epochs", "events"}
            verified_history = verify_revocation_epoch_chain(
                tenant_id=tenant, epochs=snapshot.epochs, events=snapshot.events
            )
            assert verified_history.current_epoch == 1
            assert verified_history.head_digest == event["event_digest"]
            with pytest.raises(ReplayDetected):
                await ledger.append_scoped_revocation(tenant_id=tenant, scope_chain=chain, signed_request=jws)
            with psycopg.connect(DSN) as conn:
                row = conn.execute(
                    "SELECT authority,revoker,scope_hop,subject_type FROM public.ada_revocation_authorizations WHERE tenant_id=%s",
                    (tenant,)).fetchone()
            assert row == ("delegation", "agent:a", 1, "principal")
            with pytest.raises(LedgerRejected) as exc:
                await accept()
            assert exc.value.reason == "revoked"
            await ledger.append_scoped_revocation(
                tenant_id=tenant,
                signed_request=request(admin, "tenant:admin", "executor", principal_subject_digest(consumer),
                                       authority="tenant", tenant=tenant))
            snapshot = await ledger.get_revocation_epoch_chain(tenant_id=tenant)
            assert set(snapshot.as_json()) == {"tenant_id", "epochs", "events"}
            verified_history = verify_revocation_epoch_chain(
                tenant_id=tenant, epochs=snapshot.epochs, events=snapshot.events
            )
            assert verified_history.current_epoch == 2
            assert verified_history.event_count == 2
        finally:
            await ledger.close()

    asyncio.run(run())


def test_unregistered_tenant_authority_kid_is_rejected():
    jws = request(KeySigner("unknown-kid"), "tenant:admin", "workload", "2" * 64, authority="tenant")
    with pytest.raises(RevocationScopeError, match="not a registered"):
        verify(jws, authority_keys={})


def test_revocation_request_producer_rejects_invalid_ttl_and_jti():
    chain, signers, _ = setup()
    subject = delegation_digest(chain[2])
    with pytest.raises(ValueError, match="ttl_seconds"):
        create_revocation_request(
            signer=signers[1], tenant_id=TENANT, revoker="agent:a", authority="delegation",
            subject_type="delegation", subject_digest=subject, reason_code="key_compromise",
            scope_chain=chain, ttl_seconds=601,
        )
    with pytest.raises(ValueError, match="jti"):
        create_revocation_request(
            signer=signers[1], tenant_id=TENANT, revoker="agent:a", authority="delegation",
            subject_type="delegation", subject_digest=subject, reason_code="key_compromise",
            scope_chain=chain, jti="",
        )
    with pytest.raises(ValueError, match="jti"):
        create_revocation_request(
            signer=signers[1], tenant_id=TENANT, revoker="agent:a", authority="delegation",
            subject_type="delegation", subject_digest=subject, reason_code="key_compromise",
            scope_chain=chain, jti="x" * 129,
        )


def test_revocation_request_verifier_rejects_nonpositive_lifetime_and_nonstring_jti():
    import base64
    import json

    from ada_ledger.canonical_json import canonicalize_json

    chain, signers, roots = setup()
    now = datetime.now(UTC).replace(microsecond=0)
    valid = request(signers[1], "agent:a", "delegation", delegation_digest(chain[2]), chain=chain)
    header_segment, payload_segment, _ = valid.split(".")
    header = json.loads(base64.urlsafe_b64decode(header_segment + "=" * (-len(header_segment) % 4)))
    payload = json.loads(base64.urlsafe_b64decode(payload_segment + "=" * (-len(payload_segment) % 4)))

    for mutation in ("expiry_before_iat", "nonstring_jti"):
        changed = dict(payload)
        if mutation == "expiry_before_iat":
            changed["exp"] = changed["iat"] - 1
        else:
            changed["jti"] = 123
        h = base64.urlsafe_b64encode(canonicalize_json(header)).rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(canonicalize_json(changed)).rstrip(b"=").decode()
        signing_input = f"{h}.{p}".encode("ascii")
        compact = f"{h}.{p}." + base64.urlsafe_b64encode(signers[1].sign(signing_input)).rstrip(b"=").decode()
        with pytest.raises(RevocationScopeError):
            verify_revocation_request(
                compact, tenant_id=TENANT, scope_chain=chain, trusted_root_keys=roots, now=now
            )


def test_tenant_authority_issuer_must_match_registered_anchor_subject():
    authority = KeySigner("tenant-revoker")
    jws = request(authority, "tenant:spoof", "workload", "2" * 64, authority="tenant")
    with pytest.raises(RevocationScopeError, match="registered authority subject"):
        verify(
            jws,
            authority_keys={"tenant-revoker": authority.public_jwk()},
        )
