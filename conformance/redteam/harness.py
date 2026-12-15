"""``adae-redteam``: scripted attacks that must all FAIL against hardened ADAE.

Run against a fresh database built from the repository migrations
(``--bootstrap``) or an existing migrated database. Each attack reports
``blocked: true`` when the implementation refused it. A control request is run
first and must be *accepted*, so a harness that blocks everything cannot pass.
The machine-readable report lists every attack, the observed outcome and the
reason code.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import socket
import sys
import threading
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ada_ledger.canonical_json import canonicalize_json, sha256_json
from ada_ledger.delegation import delegation_digest
from ada_ledger.signing import LocalEd25519Signer

from .env import Env, b64u, bootstrap_database, drop_database


@dataclass
class AttackResult:
    id: str
    category: str
    description: str
    blocked: bool
    outcome: str
    reason: str | None


ATTACKS: list[tuple[str, str, str, Callable[[Env], Awaitable[tuple[bool, str, str | None]]]]] = []


def attack(attack_id: str, category: str, description: str):
    def register(fn):
        ATTACKS.append((attack_id, category, description, fn))
        return fn
    return register


async def expect_refusal(coro: Awaitable[Any], *, accept_types: tuple[type[BaseException], ...] = (Exception,)):
    """Run an attack step; blocked when it raises, not blocked when it succeeds."""
    try:
        result = await coro
    except accept_types as exc:
        detail = str(exc).split("\n")[0][:160]
        return True, f"refused: {detail}", getattr(exc, "reason", None) or type(exc).__name__
    return False, f"ACCEPTED: {str(result)[:200]}", None


# --------------------------------------------------------------------------- attacks


@attack("replay", "replay", "resubmit an accepted request with the same nonce")
async def _replay(env: Env):
    chain, _ = env.chain()
    nonce = uuid.uuid4().hex
    await env.accept(chain, nonce=nonce)
    return await expect_refusal(env.accept(chain, nonce=nonce))


@attack("nonce_reuse", "replay", "reuse a delegatee proof-of-possession jti for a second MCP request")
async def _nonce_reuse(env: Env):
    backend, request = await _mcp_backend(env)
    first = await backend.authorize_action(request)
    if not first.allowed:
        return False, f"control MCP request was denied: {first.reason}", first.reason
    second = await backend.authorize_action(request)
    return (not second.allowed), ("refused" if not second.allowed else "ACCEPTED twice"), second.reason


@attack("scope_widening_hop_n", "attenuation", "hop 2 re-signed with an action its parent never delegated")
async def _scope_widening(env: Env):
    chain, _ = env.chain(overrides={2: {"actions": ["payment:create", "payment:refund"]}})
    return await expect_refusal(env.accept(chain))


@attack("ceiling_inflation", "attenuation", "service_role caller presents a re-hashed envelope with a larger max_calls")
async def _ceiling_inflation(env: Env):

    chain, _ = env.chain()
    forged = json.loads(json.dumps(chain))
    forged[2]["payload"]["max_calls"] = 10_000
    call = await _raw_v4_call(env, forged)
    blocked, outcome, _ = await expect_refusal(call())
    python_blocked, _o, reason = await expect_refusal(env.accept(forged))
    return blocked and python_blocked, outcome, reason or "attenuation_violation"


@attack("expired_hop", "validity", "an intermediate hop expired one second ago")
async def _expired(env: Env):
    chain, _ = env.chain(overrides={1: {"expires_at": int(time.time()) - 1}})
    return await expect_refusal(env.accept(chain))


@attack("revoked_parent", "revocation", "request after the root delegation was revoked")
async def _revoked_parent(env: Env):
    chain, _ = env.chain()
    await env.accept(chain)
    await _revoke(env, delegation_digest(chain[0]))
    return await expect_refusal(env.accept(chain))


@attack("revoked_key_mid_keepalive", "revocation", "revoke the peer identity between two requests on one keep-alive socket")
async def _revoked_keepalive(env: Env):
    import requests
    import uvicorn

    from ada_ledger.connection_guard import (
        LedgerRevocationOracle,
        RevocationConnectionGuard,
        TransportIdentity,
        connection_key,
    )
    from ada_ledger.revocation_subjects import principal_subject_digest

    loop = asyncio.get_running_loop()
    oracle = LedgerRevocationOracle(env.ledger)
    peer = "spiffe://redteam.example.org/ns/prod/agent-c"

    class ThreadedOracle:
        async def revoked_subjects(self, **kwargs):
            return asyncio.run_coroutine_threadsafe(oracle.revoked_subjects(**kwargs), loop).result(10)

        async def current_epoch(self, **kwargs):
            return asyncio.run_coroutine_threadsafe(oracle.current_epoch(**kwargs), loop).result(10)

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": str(scope["client"][1]).encode()})

    guard = RevocationConnectionGuard(
        app, oracle=ThreadedOracle(), trust_domain_tenants={"redteam.example.org": env.tenant},
        identity_resolver=lambda scope: TransportIdentity(connection_key(scope), peer, b64u(b"\x09" * 32)))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(guard, host="127.0.0.1", port=port, log_level="error", lifespan="off", http="h11"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        await asyncio.sleep(0.02)
    try:
        session = requests.Session()
        session.trust_env = False
        url = f"http://127.0.0.1:{port}/"
        first = await asyncio.to_thread(session.get, url, timeout=10)
        await _revoke(env, principal_subject_digest(peer))
        second = await asyncio.to_thread(session.get, url, timeout=10)
        same_socket = first.status_code == 200
        blocked = second.status_code == 403 and same_socket
        return blocked, f"before={first.status_code} after={second.status_code} socket_port={first.text}", \
            (second.json().get("reason") if second.status_code == 403 else None)
    finally:
        server.should_exit = True
        await asyncio.to_thread(thread.join, 10)


@attack("alg_none", "crypto", "delegatee proof with alg=none and no signature")
async def _alg_none(env: Env):
    backend, request = await _mcp_backend(env)
    _h, p, _s = request.delegatee_proof.split(".")
    header = b64u(canonicalize_json({"alg": "none", "kid": "agent:c-key", "typ": "adae-delegatee-pop+jws"}))
    forged = _replace(request, delegatee_proof=f"{header}.{p}.")
    decision = await backend.authorize_action(forged)
    return (not decision.allowed), "refused" if not decision.allowed else "ACCEPTED", decision.reason


@attack("kid_confusion", "crypto", "proof signed by an intermediate delegate's key using the terminal key's kid")
async def _kid_confusion(env: Env):
    from ada_ledger.binding import create_delegatee_proof

    backend, request = await _mcp_backend(env)
    impostor = LocalEd25519Signer("agent:c-key")  # same kid, attacker-controlled key
    proof = create_delegatee_proof(
        signer=impostor, audience="adae-mcp", tenant_id=env.tenant,
        action={"action": request.action, "resource": request.resource, "audience": request.audience,
                "amount_minor": 0, "currency": None, "parameters": {}},
        chain_digests=[delegation_digest(e) for e in request.delegation_chain])
    decision = await backend.authorize_action(_replace(request, delegatee_proof=proof))
    return (not decision.allowed), "refused" if not decision.allowed else "ACCEPTED", decision.reason


@attack("svid_audience_swap", "binding", "JWT-SVID minted for another service presented to the ADAE HTTP API")
async def _svid_swap(env: Env):
    message, body, transport, svid = await _http_request(env)
    from ada_ledger.interop import VerifiedSpiffeJwtSvid

    swapped = VerifiedSpiffeJwtSvid(svid.spiffe_id, ("billing-service",), svid.expires_at, "k", "ES256", "j", {})
    return await expect_refusal(env.ledger.verify_and_consume_http_bundle(
        message=message, body=body, transport=transport, verified_svid=swapped,
        access_token_claims={"sub": svid.spiffe_id.value, "cnf": {"x5t#S256": transport.cert_thumbprint}}))


@attack("cross_tenant", "isolation", "chain rooted in tenant A presented to tenant B")
async def _cross_tenant(env: Env):
    other = env.new_tenant()
    await env.ledger.register_revocation_consumer(
        tenant_id=other, consumer_id=env.CONSUMER, display_name="rt", key_id=env.ack.kid,
        public_jwk=dict(env.ack.public_jwk(), alg="EdDSA"))
    chain, _ = env.chain()
    return await expect_refusal(env.accept(chain, tenant=other))


@attack("race_double_spend", "concurrency", "8 concurrent workers spend a max_calls=1 delegation")
async def _race(env: Env):
    chain, _ = env.chain(ceilings=(10, 8, 1))
    await env.ack_all()
    epoch = await env.ledger.get_revocation_epoch(tenant_id=env.tenant)
    results = await asyncio.gather(*(env.accept(chain, epoch=epoch) for _ in range(8)), return_exceptions=True)
    accepted = sum(isinstance(item, dict) for item in results)
    reasons = sorted({getattr(item, "reason", type(item).__name__) for item in results if not isinstance(item, dict)})
    return accepted == 1, f"accepted={accepted} of 8", ",".join(reasons)


@attack("log_fork_split_view", "transparency", "operator shows a witness a forked tree for the same origin")
async def _fork(env: Env):
    import tempfile

    from ada_ledger.tlog import (
        checkpoint_body,
        consistency_proof,
        root_from_leaf_hashes,
        sign_checkpoint,
        verifier_for,
    )
    from ada_ledger.transparency import leaf_hash
    from ada_ledger.witness import Witness, build_add_checkpoint_request

    log = LocalEd25519Signer("rt-log")
    origin = "redteam.adae/log"
    honest = [leaf_hash({"i": i}) for i in range(6)]
    fork = honest[:2] + [leaf_hash({"forged": True})] + honest[3:] + [leaf_hash({"i": 6})]
    with tempfile.TemporaryDirectory() as tmp:
        witness = Witness(signer=LocalEd25519Signer("rt-w"), name="rt-w",
                          log_verifiers={origin: verifier_for(log, "rt-log")}, state_path=Path(tmp) / "s.json")
        note = sign_checkpoint(checkpoint_body(origin, 6, root_from_leaf_hashes(honest)), log, "rt-log")
        assert witness.add_checkpoint(build_add_checkpoint_request(0, [], note))[0] == 200
        forked = sign_checkpoint(checkpoint_body(origin, 7, root_from_leaf_hashes(fork)), log, "rt-log")
        status, body = witness.add_checkpoint(build_add_checkpoint_request(6, consistency_proof(fork, 6), forked))
    return status != 200, f"witness answered {status}", body.strip()


@attack("witness_collusion_below_quorum", "transparency", "log operator plus one colluding witness (quorum 2)")
async def _collusion(env: Env):
    from ada_ledger.tlog import (
        add_signature_lines,
        checkpoint_body,
        cosignature_line,
        sign_checkpoint,
        verifier_for,
        verify_checkpoint,
    )

    log, colluder, honest1, honest2 = (LocalEd25519Signer(n) for n in ("rt-log", "w-bad", "w-1", "w-2"))
    body = checkpoint_body("redteam.adae/log", 3, "ab" * 32)
    note = add_signature_lines(sign_checkpoint(body, log, "rt-log"),
                               [cosignature_line(body, colluder, "w-bad"), cosignature_line(body, log, "w-1")])

    async def verify():
        return verify_checkpoint(note, log_verifier=verifier_for(log, "rt-log"), quorum=2, witness_verifiers=[
            verifier_for(colluder, "w-bad", cosignature=True), verifier_for(honest1, "w-1", cosignature=True),
            verifier_for(honest2, "w-2", cosignature=True)])

    return await expect_refusal(verify())


@attack("unsigned_receipt", "provenance", "accept an action without a signed receipt / ship evidence without a signature")
async def _unsigned_receipt(env: Env):
    from ada_ledger.postgres import PostgresLedger

    unsigned_ledger = PostgresLedger(env.dsn, receipt_signer=None, min_size=1, max_size=1)
    await unsigned_ledger.open()
    try:
        chain, _ = env.chain()
        await env.ack_all()
        blocked, outcome, reason = await expect_refusal(unsigned_ledger.accept_request(
            tenant_id=env.tenant, consumer_id=env.CONSUMER, delegation_chain=chain,
            action={"action": "payment:create", "resource": "account:123", "audience": "payments-api"},
            verification=env.verification(), nonce=uuid.uuid4().hex,
            nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
            epoch_claim=await env.ledger.get_revocation_epoch(tenant_id=env.tenant)))
    finally:
        await unsigned_ledger.close()
    sql_call = await _raw_v4_call(env, env.chain()[0])
    sql_blocked, _o, sql_reason = await expect_refusal(sql_call())
    blocked = blocked and sql_blocked and "receipt_required" in str(sql_reason) + _o
    from ada_ledger.receipts import RECEIPT_TYP, ReceiptError, sign_jws, verify_receipt

    signed = sign_jws({"profile": "adae-action-receipt/1"}, env.receipt_signer, RECEIPT_TYP)
    try:
        verify_receipt(signed.rsplit(".", 1)[0] + ".", env.receipt_signer.public_jwk())
        evidence_blocked = False
    except ReceiptError:
        evidence_blocked = True
    return blocked and evidence_blocked, outcome, reason


@attack("cross_org_missing_signature", "liability", "cross-org hop with a statement signed by only one organization")
async def _cross_org(env: Env):
    from ada_ledger.cross_org_responsibility import (
        _b64,
        _unb64,
        cbor_decode,
        cbor_encode,
        sign_responsibility_statement,
        statement_payload,
    )
    from ada_ledger.trust import jwk_thumbprint

    acme, globex = LocalEd25519Signer("acme-org"), LocalEd25519Signer("globex-org")
    env.anchor(env.tenant, "organization", "acme", acme.public_jwk())
    env.anchor(env.tenant, "organization", "globex", globex.public_jwk())
    import psycopg

    for principal, org in (("org:acme", "acme"), ("agent:a", "acme"), ("agent:b", "globex"), ("agent:c", "globex")):
        env.sql("""INSERT INTO public.ada_principal_policies(tenant_id,principal_id,authority_subjects,approver_subjects,
                   capability_ceiling,organization_id) VALUES(%s,%s,%s,'[]',%s,%s) ON CONFLICT DO NOTHING""",
                (env.tenant, principal, psycopg.types.json.Jsonb(["org:acme"]), psycopg.types.json.Jsonb(["payment:create"]), org))
    terms = sha256_json({"terms": "redteam"})
    env.sql("INSERT INTO public.ada_liability_terms(tenant_id,terms_id,terms_version,terms_digest) VALUES(%s,'t','1',%s)",
            (env.tenant, terms))
    chain, _ = env.chain()
    now = int(time.time())
    payload = statement_payload(
        tenant_id=env.tenant, hop_index=1, hop_digest=delegation_digest(chain[1]),
        delegator={"principal": "agent:a", "organization_id": "acme", "key_thumbprint": jwk_thumbprint(acme.public_jwk())},
        delegatee={"principal": "agent:b", "organization_id": "globex", "key_thumbprint": jwk_thumbprint(globex.public_jwk())},
        terms_id="t", terms_version="1", terms_digest_hex=terms, liability_cap_minor=1, currency="USD",
        jurisdiction="US", effective_at=now - 60, expires_at=now + 600)
    full = sign_responsibility_statement(payload, delegator_signer=acme, delegatee_signer=globex)
    one = cbor_decode(_unb64(full))
    one.value[3] = one.value[3][:1]
    blocked, outcome, reason = await expect_refusal(env.accept(chain, statements=[_b64(cbor_encode(one))]))
    control = await env.accept(chain, statements=[full])  # the properly dual-signed statement is accepted
    return blocked and control["cross_org_hops"] == 1, outcome, reason


# --------------------------------------------------------------------------- helpers


async def _raw_v4_call(env: Env, chain, *, receipt: dict | None = None):
    """A compromised service_role caller invoking ada_accept_action_v4 directly."""
    import psycopg

    await env.ack_all()
    epoch = await env.ledger.get_revocation_epoch(tenant_id=env.tenant)
    items = [{"delegation_digest": delegation_digest(e), "envelope_canonical": canonicalize_json(e).decode()} for e in chain]
    request = {"tenant_id": env.tenant, "nonce": uuid.uuid4().hex, "consumer_id": env.CONSUMER,
               "nonce_expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
               "action": {"jti": uuid.uuid4().hex, "action_digest": "a" * 64, "agent_id": chain[-1]["payload"]["delegatee"],
                          "delegation_digest": items[-1]["delegation_digest"], "previous_action_digest": None,
                          "action": "payment:create", "resource": "account:123", "audience": "payments-api"},
               "chain": items, "verification": env.verification(), "epoch_claim": epoch.as_json()}
    if receipt is not None:
        request["receipt"] = receipt

    async def call():
        with psycopg.connect(env.dsn) as conn:
            return conn.execute("SELECT public.ada_accept_action_v4(%s::jsonb)", (json.dumps(request),)).fetchone()

    return call


async def _revoke(env: Env, digest: str) -> None:
    epoch = await env.ledger.get_revocation_epoch(tenant_id=env.tenant)
    await env.ledger.append_revocation_event(
        tenant_id=env.tenant, expected_epoch=epoch.epoch, revoked_digest=digest, reason_code="redteam",
        effective_at=datetime.now(UTC), event_digest=sha256_json({"r": digest, "n": uuid.uuid4().hex}),
        signed_event="redteam-signed-revocation-" + uuid.uuid4().hex)
    await env.ack_all()


def _replace(request, **changes):
    from ada_ledger.mcp_server import McpActionRequest

    return McpActionRequest(**{**{f: getattr(request, f) for f in request.__slots__}, **changes})


async def _mcp_backend(env: Env):
    import psycopg

    from ada_ledger.binding import create_delegatee_proof
    from ada_ledger.enterprise_authorization import PostgresMcpAuthorizationBackend
    from ada_ledger.interop import SpiffeId, VerifiedSpiffeJwtSvid
    from ada_ledger.mcp_server import McpActionRequest, McpPrincipal

    env.sql("""INSERT INTO public.ada_principal_policies(tenant_id,principal_id,authority_subjects,approver_subjects,
               capability_ceiling,organization_id) VALUES(%s,'agent:c',%s,'[]',%s,'acme') ON CONFLICT DO NOTHING""",
            (env.tenant, psycopg.types.json.Jsonb(["org:acme"]), psycopg.types.json.Jsonb(["payment:create"])))
    svid = VerifiedSpiffeJwtSvid(SpiffeId("redteam.example.org", "/ns/prod/adae-executor"), ("adae-mcp-executor",),
                                 datetime.now(UTC) + timedelta(hours=1), "k", "ES256", "j", {})
    backend = PostgresMcpAuthorizationBackend(ledger=env.ledger, executor_svid=svid, executor_svid_audience="adae-mcp-executor")
    chain, signers = env.chain()
    await env.ack_all()
    epoch = await env.ledger.get_revocation_epoch(tenant_id=env.tenant)
    proof = create_delegatee_proof(
        signer=signers[-1], audience="adae-mcp", tenant_id=env.tenant,
        action={"action": "payment:create", "resource": "account:123", "audience": "payments-api",
                "amount_minor": 0, "currency": None, "parameters": {}},
        chain_digests=[delegation_digest(e) for e in chain])
    request = McpActionRequest(
        principal=McpPrincipal(env.tenant, "agent:c", "redteam-client", frozenset({"adae:connect", "adae:authorize"})),
        action="payment:create", resource="account:123", audience="payments-api", delegation_chain=tuple(chain),
        delegation_digest=sha256_json(chain), request_id=uuid.uuid4().hex, revocation_epoch=epoch.epoch,
        revocation_epoch_observed_at=epoch.observed_at, delegatee_proof=proof)
    return backend, request


async def _http_request(env: Env):
    import requests

    from ada_ledger.connection_guard import TransportIdentity
    from ada_ledger.http_signatures import sign_http_message
    from ada_ledger.interop import SpiffeId, VerifiedSpiffeJwtSvid

    env.sql("INSERT INTO public.ada_tenant_trust_domains(trust_domain,tenant_id) VALUES('redteam.example.org',%s) "
            "ON CONFLICT DO NOTHING", (env.tenant,))
    chain, signers = env.chain(principals=("org:acme", "agent:a", "agent:b", env.CONSUMER))
    await env.ack_all()
    epoch = await env.ledger.get_revocation_epoch(tenant_id=env.tenant)
    verification = env.verification()
    verification.pop("spiffe_identity")
    body = canonicalize_json({"tenant_id": env.tenant, "delegation_chain": chain, "verification": verification,
                              "action": {"action": "payment:create", "resource": "account:123", "audience": "payments-api"},
                              "revocation_epoch": epoch.as_json()})
    message = requests.Request("POST", "https://adae.redteam.example/v1/actions", data=body,
                               headers={"Content-Type": "application/json"}).prepare()
    now = datetime.now(UTC).replace(microsecond=0)
    sign_http_message(message, body=body, signer=signers[-1], nonce=secrets.token_urlsafe(24),
                      created=now, expires=now + timedelta(minutes=2))
    transport = TransportIdentity("rt-conn", env.CONSUMER, b64u(b"\x05" * 32))
    svid = VerifiedSpiffeJwtSvid(SpiffeId("redteam.example.org", "/ns/prod/adae-executor"), ("adae-action-api",),
                                 datetime.now(UTC) + timedelta(minutes=5), "k", "ES256", "j", {})
    return message, body, transport, svid


async def _control(env: Env) -> list[str]:
    """Legitimate requests on every path must succeed, or the harness is meaningless."""
    failures = []
    chain, _ = env.chain()
    try:
        await env.accept(chain)
    except Exception as exc:  # noqa: BLE001
        failures.append(f"ledger path: {exc!r}")
    backend, request = await _mcp_backend(env)
    decision = await backend.authorize_action(request)
    if not decision.allowed:
        failures.append(f"MCP path: {decision.reason}")
    message, body, transport, svid = await _http_request(env)
    try:
        await env.ledger.verify_and_consume_http_bundle(
            message=message, body=body, transport=transport, verified_svid=svid,
            access_token_claims={"sub": svid.spiffe_id.value, "cnf": {"x5t#S256": transport.cert_thumbprint}})
    except Exception as exc:  # noqa: BLE001
        failures.append(f"HTTP path: {exc!r}")
    return failures


async def run_attacks(dsn: str, only: set[str] | None = None) -> dict[str, Any]:
    results: list[AttackResult] = []
    control_env = await Env(dsn).open()
    try:
        control_failures = await _control(control_env)
    finally:
        await control_env.close()
    for attack_id, category, description, fn in ATTACKS:
        if only and attack_id not in only:
            continue
        env = await Env(dsn).open()
        try:
            blocked, outcome, reason = await fn(env)
        except Exception as exc:  # noqa: BLE001 - a crashing attack is reported, not hidden
            blocked, outcome, reason = False, f"harness error: {exc!r}"[:300], None
        finally:
            await env.close()
        results.append(AttackResult(attack_id, category, description, bool(blocked), outcome, reason))
    return {
        "profile": "adae-redteam-report/1",
        "generated_at": datetime.now(UTC).isoformat(),
        "control_passed": not control_failures,
        "control_failures": control_failures,
        "attacks": len(results),
        "blocked": sum(item.blocked for item in results),
        "not_blocked": [item.id for item in results if not item.blocked],
        "results": [asdict(item) for item in results],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="adae-redteam", description="Scripted attacks against hardened ADAE")
    parser.add_argument("--database-url", default=os.getenv("ADA_TEST_DATABASE_URL"),
                        help="PostgreSQL server (with --bootstrap) or a migrated ADAE database")
    parser.add_argument("--bootstrap", action="store_true", help="create a fresh Supabase-layout database from the migrations")
    parser.add_argument("--keep", action="store_true", help="keep the bootstrapped database")
    parser.add_argument("--only", action="append")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args(argv)
    if args.list:
        for attack_id, category, description, _fn in ATTACKS:
            print(f"{attack_id:32} {category:14} {description}")
        return 0
    if not args.database_url:
        parser.error("--database-url (or ADA_TEST_DATABASE_URL) is required")
    dsn = bootstrap_database(args.database_url) if args.bootstrap else args.database_url
    try:
        report = asyncio.run(run_attacks(dsn, set(args.only) if args.only else None))
    finally:
        if args.bootstrap and not args.keep:
            drop_database(args.database_url, dsn)
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.report:
        args.report.write_text(text + "\n")
    print(json.dumps({k: report[k] for k in ("control_passed", "control_failures", "attacks", "blocked", "not_blocked")},
                     indent=2))
    for item in report["results"]:
        print(f"{'BLOCKED' if item['blocked'] else 'NOT BLOCKED':12} {item['id']:32} {item['reason'] or ''}")
    return 0 if report["control_passed"] and not report["not_blocked"] else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
