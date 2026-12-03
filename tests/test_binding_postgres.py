"""Item 4: dual-layer binding on the RFC 9421 HTTP path (real PostgreSQL)."""
from __future__ import annotations

import asyncio
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest

try:
    import psycopg
except ImportError:  # pragma: no cover
    psycopg = None

DSN = os.getenv("ADA_TEST_DATABASE_URL")
if not DSN or psycopg is None or not os.getenv("ADA_TEST_BASE_DATABASE_URL"):
    pytest.skip("binding tests need ADA_TEST_DATABASE_URL", allow_module_level=True)

import requests
from adae_testkit import (
    RECEIPT_SIGNER,
    KeySigner,
    ack_all,
    add_trust_anchor,
    build_chain,
    new_tenant,
    register_consumer,
    verification_record,
)
from test_connection_guard import make_svid_certificate

from ada_ledger.canonical_json import canonicalize_json
from ada_ledger.connection_guard import TransportIdentity, certificate_thumbprint
from ada_ledger.http_signatures import HttpSignatureError, sign_http_message
from ada_ledger.interop import SpiffeId, VerifiedSpiffeJwtSvid
from ada_ledger.postgres import LedgerRejected, PostgresLedger, ReplayDetected
from ada_ledger.request_path import RequestDenied

DOMAIN = "agents-{}.example.org"


class Ctx:
    pass


async def setup(ledger, *, delegatee_is_spiffe=True):
    ctx = Ctx()
    ctx.tenant = new_tenant(DSN)
    ctx.domain = DOMAIN.format(uuid.uuid4().hex[:8])
    ctx.peer = f"spiffe://{ctx.domain}/ns/prod/agent-c"
    ctx.root = KeySigner("root-key")
    add_trust_anchor(DSN, ctx.tenant, key_type="root_authority", subject="org:acme", jwk=ctx.root.public_jwk())
    with psycopg.connect(DSN) as conn:
        conn.execute("INSERT INTO public.ada_tenant_trust_domains(trust_domain,tenant_id) VALUES(%s,%s)", (ctx.domain, ctx.tenant))
    ctx.ack = await register_consumer(ledger, ctx.tenant, ctx.peer)
    terminal = ctx.peer if delegatee_is_spiffe else "agent:c"
    ctx.chain, ctx.signers = build_chain(root_signer=ctx.root, principals=("org:acme", "agent:a", "agent:b", terminal))
    der, _ = make_svid_certificate(ctx.peer)
    ctx.transport = TransportIdentity("conn-1", ctx.peer, certificate_thumbprint(der))
    ctx.svid = VerifiedSpiffeJwtSvid(SpiffeId(ctx.domain, "/ns/prod/agent-c"), ("adae-action-api",),
                                     datetime.now(UTC) + timedelta(minutes=5), "svid-k1", "ES256", "svid-1", {"sub": ctx.peer})
    ctx.token = {"sub": terminal, "cnf": {"x5t#S256": ctx.transport.cert_thumbprint}}
    return ctx


async def signed_request(ledger, ctx, *, signer=None, body_tenant=None):
    await ack_all(ledger, ctx.tenant, ctx.peer, ctx.ack)
    epoch = await ledger.get_revocation_epoch(tenant_id=ctx.tenant)
    verification = verification_record(ctx.tenant, ctx.peer)
    verification.pop("spiffe_identity")
    body = canonicalize_json({
        "tenant_id": body_tenant or ctx.tenant,
        "action": {"action": "payment:create", "resource": "account:123", "audience": "payments-api",
                   "amount_minor": 25, "currency": "USD"},
        "delegation_chain": ctx.chain,
        "verification": verification,
        "revocation_epoch": epoch.as_json(),
    })
    message = requests.Request("POST", "https://adae.example.org/v1/actions", data=body,
                               headers={"Content-Type": "application/json"}).prepare()
    now = datetime.now(UTC).replace(microsecond=0)
    sign_http_message(message, body=body, signer=signer or ctx.signers[-1], nonce=secrets.token_urlsafe(24),
                      created=now, expires=now + timedelta(minutes=2))
    return message, body


def run(body, **kwargs):
    async def wrapper():
        ledger = PostgresLedger(DSN, receipt_signer=RECEIPT_SIGNER, min_size=1, max_size=3)
        await ledger.open()
        try:
            await body(ledger, await setup(ledger, **kwargs))
        finally:
            await ledger.close()
    asyncio.run(wrapper())


def call(ledger, ctx, message, body, **overrides):
    kwargs = {"message": message, "body": body, "transport": ctx.transport, "verified_svid": ctx.svid,
              "access_token_claims": ctx.token}
    kwargs.update(overrides)
    return ledger.verify_and_consume_http_bundle(**kwargs)


def test_bound_request_is_accepted_and_replay_is_detected():
    async def body(ledger, ctx):
        message, raw = await signed_request(ledger, ctx)
        receipt = await call(ledger, ctx, message, raw)
        assert receipt["accepted_actions"] == 1
        with psycopg.connect(DSN) as conn:
            evidence = conn.execute(
                "SELECT verification_json->'request_binding' FROM public.ada_action_receipt_context WHERE tenant_id=%s",
                (ctx.tenant,)).fetchone()[0]
        assert evidence["transport_spiffe_id"] == ctx.peer and evidence["pop_method"] == "rfc9421"
        with pytest.raises(ReplayDetected):
            await call(ledger, ctx, message, raw)
    run(body)


def test_signature_by_a_non_terminal_key_is_not_proof_of_possession():
    async def body(ledger, ctx):
        message, raw = await signed_request(ledger, ctx, signer=ctx.signers[2])
        with pytest.raises(HttpSignatureError):
            await call(ledger, ctx, message, raw)
    run(body)


def test_svid_subject_or_audience_swap_is_rejected():
    async def body(ledger, ctx):
        message, raw = await signed_request(ledger, ctx)
        other = VerifiedSpiffeJwtSvid(SpiffeId(ctx.domain, "/ns/prod/mallory"), ("adae-action-api",),
                                      datetime.now(UTC) + timedelta(minutes=5), "k", "ES256", "j", {})
        with pytest.raises(RequestDenied) as exc:
            await call(ledger, ctx, message, raw, verified_svid=other)
        assert exc.value.reason == "binding_mismatch"
        swapped = VerifiedSpiffeJwtSvid(ctx.svid.spiffe_id, ("other-service",), ctx.svid.expires_at, "k", "ES256", "j", {})
        with pytest.raises(LedgerRejected, match="audience"):
            await call(ledger, ctx, message, raw, verified_svid=swapped)
    run(body)


@pytest.mark.parametrize("case", ["unbound_token", "other_certificate", "tenant_claim_conflict", "token_subject"])
def test_token_must_be_certificate_bound_and_consistent(case):
    async def body(ledger, ctx):
        message, raw = await signed_request(ledger, ctx)
        token = {
            "unbound_token": {"sub": ctx.peer},
            "other_certificate": {"sub": ctx.peer, "cnf": {"x5t#S256": "A" * 43}},
            "tenant_claim_conflict": {**ctx.token, "tenant_id": str(uuid.uuid4())},
            "token_subject": {**ctx.token, "sub": "agent:mallory"},
        }[case]
        with pytest.raises(RequestDenied) as exc:
            await call(ledger, ctx, message, raw, access_token_claims=token)
        assert exc.value.reason == "binding_mismatch"
    run(body)


def test_tenant_comes_from_the_registered_trust_domain_not_the_body():
    async def body(ledger, ctx):
        message, raw = await signed_request(ledger, ctx, body_tenant=str(uuid.uuid4()))
        with pytest.raises(LedgerRejected) as exc:
            await call(ledger, ctx, message, raw)
        assert exc.value.reason == "cross_tenant"
        message, raw = await signed_request(ledger, ctx)
        foreign = TransportIdentity("conn-2", "spiffe://unregistered.example.org/ns/x", ctx.transport.cert_thumbprint)
        with pytest.raises(LedgerRejected) as exc:
            await call(ledger, ctx, message, raw, transport=foreign)
        assert exc.value.reason == "trust_domain_not_registered"
    run(body)


def test_non_spiffe_delegatee_requires_a_registered_workload_binding():
    async def body(ledger, ctx):
        message, raw = await signed_request(ledger, ctx)
        with pytest.raises(RequestDenied) as exc:
            await call(ledger, ctx, message, raw, access_token_claims={**ctx.token, "sub": ctx.peer})
        assert exc.value.reason == "binding_mismatch"
        with psycopg.connect(DSN) as conn:
            conn.execute("INSERT INTO public.ada_principal_workload_bindings(tenant_id,principal,spiffe_id) VALUES(%s,'agent:c',%s)",
                         (ctx.tenant, ctx.peer))
        message, raw = await signed_request(ledger, ctx)
        assert (await call(ledger, ctx, message, raw))["accepted_actions"] == 1
    run(body, delegatee_is_spiffe=False)
