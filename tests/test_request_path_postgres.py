"""H2/H3/M4/M7: the single hardened request path against real PostgreSQL.

Positive and adversarial tests for ``PostgresLedger.accept_request`` and the
``ada_accept_action_v4`` / ``ada_claim_action_execution_v1`` RPCs on the
Supabase layout.
"""
from __future__ import annotations

import asyncio
import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest

try:
    import psycopg
except ImportError:  # pragma: no cover
    psycopg = None

DSN = os.getenv("ADA_TEST_DATABASE_URL")
if not DSN or psycopg is None or not os.getenv("ADA_TEST_BASE_DATABASE_URL"):
    pytest.skip("hardened request path tests need ADA_TEST_DATABASE_URL", allow_module_level=True)

from adae_testkit import (
    RECEIPT_SIGNER,
    KeySigner,
    ack_all,
    add_trust_anchor,
    build_chain,
    new_tenant,
    register_consumer,
    revoke,
    verification_record,
)

from ada_ledger.canonical_json import canonicalize_json, sha256_json
from ada_ledger.delegation import delegation_digest
from ada_ledger.postgres import LedgerRejected, PostgresLedger, ReplayDetected
from ada_ledger.request_path import RequestDenied, RevocationEpochClaim
from ada_ledger.revocation_subjects import (
    chain_revocation_subjects,
    key_subject_digest,
    principal_subject_digest,
)

CONSUMER = "spiffe://example.org/ns/prod/adae-executor"


class Env:
    def __init__(self, ledger: PostgresLedger, tenant: str, root: KeySigner, ack: KeySigner):
        self.ledger, self.tenant, self.root, self.ack = ledger, tenant, root, ack

    async def epoch(self) -> RevocationEpochClaim:
        await ack_all(self.ledger, self.tenant, CONSUMER, self.ack)
        return await self.ledger.get_revocation_epoch(tenant_id=self.tenant)

    def chain(self, **kwargs):
        return build_chain(root_signer=self.root, **kwargs)

    async def accept(self, chain, *, amount=0, currency=None, epoch="auto", action="payment:create",
                     execute_within_seconds=300, nonce=None, jti=None, audience="payments-api"):
        claim = await self.epoch() if epoch == "auto" else epoch
        return await self.ledger.accept_request(
            tenant_id=self.tenant, consumer_id=CONSUMER, delegation_chain=chain,
            action={"action": action, "resource": "account:123", "audience": audience,
                    "amount_minor": amount, "currency": currency, "principal_subject": chain[-1]["payload"]["delegatee"],
                    "oauth_client_id": "agent-client", "request_id": uuid.uuid4().hex,
                    **({"jti": jti} if jti else {})},
            verification=verification_record(self.tenant, CONSUMER),
            nonce=nonce or uuid.uuid4().hex, nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
            epoch_claim=claim, execute_within_seconds=execute_within_seconds,
        )

    async def claim(self, receipt, principal):
        return await self.ledger.claim_action_execution(
            tenant_id=self.tenant, action_jti=receipt["action_jti"], action_digest=receipt["action_digest"],
            principal_subject=principal, oauth_client_id="agent-client", executor_id=CONSUMER,
            allowed_audiences=["payments-api"],
        )


def run(coro_factory, *, service_role=False):
    async def wrapper():
        ledger = PostgresLedger(DSN, receipt_signer=RECEIPT_SIGNER, min_size=1, max_size=4)
        await ledger.open()
        try:
            tenant = new_tenant(DSN)
            root = KeySigner("root-key")
            add_trust_anchor(DSN, tenant, key_type="root_authority", subject="org:acme", jwk=root.public_jwk())
            ack = await register_consumer(ledger, tenant, CONSUMER)
            if service_role:
                runtime_dsn = psycopg.conninfo.make_conninfo(DSN, options="-c role=service_role")
                runtime = PostgresLedger(runtime_dsn, receipt_signer=RECEIPT_SIGNER)
                await runtime.open()
                try:
                    await coro_factory(Env(runtime, tenant, root, ack))
                finally:
                    await runtime.close()
            else:
                await coro_factory(Env(ledger, tenant, root, ack))
        finally:
            await ledger.close()
    asyncio.run(wrapper())


def raw_v4(env: Env, chain_items, *, action_overrides=None, chain_override=None, epoch=None):
    """Call ada_accept_action_v4 directly (as a compromised service_role caller would)."""
    chain = chain_override or chain_items
    terminal = chain[-1]["payload"]
    items = [{"delegation_digest": delegation_digest(e), "envelope_canonical": canonicalize_json(e).decode()} for e in chain]
    action = {"jti": uuid.uuid4().hex, "action_digest": "a" * 64, "agent_id": terminal["delegatee"],
              "delegation_digest": items[-1]["delegation_digest"], "previous_action_digest": None,
              "action": "payment:create", "resource": "account:123", "audience": "payments-api",
              "amount_minor": 0, "currency": "USD"}
    action.update(action_overrides or {})
    request = {"tenant_id": env.tenant, "nonce": uuid.uuid4().hex,
               "nonce_expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
               "consumer_id": CONSUMER, "action": action, "chain": items,
               "verification": verification_record(env.tenant, CONSUMER), "epoch_claim": epoch}
    return request


def call_v4(request):
    with psycopg.connect(DSN) as conn:
        return conn.execute("SELECT public.ada_accept_action_v4(%s::jsonb)", (json.dumps(request),)).fetchone()[0]


# ----------------------------------------------------------------------------- positive


def test_hardened_path_accepts_and_records_binding_and_signed_ceilings():
    async def body(env: Env):
        chain, _ = env.chain()
        receipt = await env.accept(chain, amount=125, currency="USD")
        assert receipt["accepted_actions"] == 1 and receipt["nonce_consumed"] is True
        assert receipt["delegation_digests"] == [delegation_digest(e) for e in chain]
        with psycopg.connect(DSN) as conn:
            usage = conn.execute(
                "SELECT delegation_digest,calls,spend_minor,max_calls,max_spend_minor FROM public.ada_delegation_usage WHERE tenant_id=%s",
                (env.tenant,)).fetchall()
            binding = conn.execute(
                "SELECT chain_digests,subject_digests,accepted_epoch,execute_before>created_at FROM public.ada_action_receipt_bindings WHERE tenant_id=%s",
                (env.tenant,)).fetchone()
        ceilings = {d: (c, int(s), mc, int(ms)) for d, c, s, mc, ms in usage}
        assert ceilings[delegation_digest(chain[0])] == (1, 125, 10, 1000)
        assert ceilings[delegation_digest(chain[2])] == (1, 125, 5, 500)
        assert binding[0] == [delegation_digest(e) for e in chain]
        expected_subjects = {s.digest for s in chain_revocation_subjects(chain)} | {principal_subject_digest(CONSUMER)}
        assert expected_subjects <= set(binding[1])
        assert binding[3] is True
        claim = await env.claim(receipt, "agent:c")
        assert claim["status"] == "claimed"
        await env.ledger.complete_action_execution(tenant_id=env.tenant, action_jti=receipt["action_jti"],
                                                   status="succeeded", result={"ok": True})
    run(body, service_role=True)


def test_sql_subject_digests_match_python_for_hostile_principals():
    principals = ['org:"quoted"', "agent:tab\there", "agent:ünïcødé/✓", "spiffe://td.example/ns/a\\b", "agent:\u0001ctl"]
    with psycopg.connect(DSN) as conn:
        for principal in principals:
            assert conn.execute("SELECT public.ada_principal_subject_digest_v1(%s)", (principal,)).fetchone()[0] \
                == principal_subject_digest(principal)
        chain, signers = build_chain(principals=("org:acme", 'agent:"a"', "agent:ü", "agent:c\tx"))
        items = [{"delegation_digest": delegation_digest(e), "envelope_canonical": canonicalize_json(e).decode()} for e in chain]
        sql = set(conn.execute("SELECT public.ada_chain_revocation_subjects_v1(%s::jsonb)", (json.dumps(items),)).fetchone()[0])
        assert sql == {s.digest for s in chain_revocation_subjects(chain)}
        assert conn.execute("SELECT public.ada_key_subject_digest_v1(%s::jsonb)", (json.dumps(signers[1].public_jwk()),)).fetchone()[0] \
            == key_subject_digest(signers[1].public_jwk())


# ----------------------------------------------------------------------------- H2 adversarial


def test_forged_or_unsigned_chain_is_rejected_before_any_write():
    async def body(env: Env):
        chain, _ = env.chain()
        tampered = json.loads(json.dumps(chain))
        tampered[2]["payload"]["max_calls"] = 9999
        with pytest.raises(RequestDenied) as exc:
            await env.accept(tampered)
        assert exc.value.reason == "invalid_delegation_chain"
        unsigned = json.loads(json.dumps(chain))
        unsigned[0]["signature"] = "A" * 86
        with pytest.raises(RequestDenied):
            await env.accept(unsigned)
        other_root = KeySigner("root-key")
        foreign, _ = build_chain(root_signer=other_root)
        with pytest.raises(RequestDenied):
            await env.accept(foreign)
        with psycopg.connect(DSN) as conn:
            assert conn.execute("SELECT count(*) FROM public.ada_request_nonces WHERE tenant_id=%s", (env.tenant,)).fetchone()[0] == 0
    run(body)


def test_ceiling_poisoning_via_legacy_preregistration_is_inert():
    async def body(env: Env):
        chain, _ = env.chain(ceilings=((10, 1000), (8, 800), (2, 500)))
        victim = delegation_digest(chain[2])
        with psycopg.connect(DSN) as conn:  # attacker pre-registers the victim digest with a wrong ceiling
            conn.execute(
                "INSERT INTO public.ada_delegation_usage(tenant_id,delegation_digest,calls,spend_minor,currency,max_calls,max_spend_minor) VALUES(%s,%s,0,0,'USD',1,0)",
                (env.tenant, victim))
        await env.accept(chain, amount=10, currency="USD")  # stored ceiling (1, 0) ignored
        await env.accept(chain, amount=10, currency="USD")
        with pytest.raises(LedgerRejected) as exc:  # signed max_calls=2 enforced
            await env.accept(chain)
        assert exc.value.reason == "call_ceiling_exceeded"
    run(body)


def test_sql_recomputes_digests_and_enforces_attenuation_without_trusting_the_caller():
    async def body(env: Env):
        chain, _ = env.chain()
        epoch = (await env.epoch()).as_json()
        bad = raw_v4(env, chain, epoch=epoch)
        bad["chain"][1]["delegation_digest"] = "f" * 64
        with pytest.raises(psycopg.errors.RaiseException, match="chain_digest_mismatch"):
            call_v4(bad)
        inflated = json.loads(json.dumps(chain))
        inflated[2]["payload"]["max_calls"] = 50  # ceiling inflation at hop N (digest recomputed by attacker)
        with pytest.raises(psycopg.errors.RaiseException, match="attenuation_violation"):
            call_v4(raw_v4(env, chain, chain_override=inflated, epoch=epoch))
        widened = json.loads(json.dumps(chain))
        widened[2]["payload"]["currency"] = "EUR"
        with pytest.raises(psycopg.errors.RaiseException, match="attenuation_violation"):
            call_v4(raw_v4(env, chain, chain_override=widened, epoch=epoch))
        with pytest.raises(psycopg.errors.RaiseException, match="terminal_binding"):
            call_v4(raw_v4(env, chain, action_overrides={"agent_id": "agent:mallory"}, epoch=epoch))
        with pytest.raises(psycopg.errors.RaiseException, match="scope_violation"):
            call_v4(raw_v4(env, chain, action_overrides={"action": "payment:refund"}, epoch=epoch))
        for amount in (0.4, -1, "5", 1.5, True):
            with pytest.raises(psycopg.Error, match="invalid_amount"):
                call_v4(raw_v4(env, chain, action_overrides={"amount_minor": amount}, epoch=epoch))
    run(body)


def test_expired_chain_is_rejected_by_python_and_by_sql():
    async def body(env: Env):
        now = datetime.now(UTC)
        chain, _ = env.chain(now=now - timedelta(hours=3), lifetime=timedelta(hours=1))
        with pytest.raises(RequestDenied):
            await env.accept(chain)
        epoch = (await env.epoch()).as_json()
        with pytest.raises(psycopg.errors.RaiseException, match="delegation_expired"):
            call_v4(raw_v4(env, chain, epoch=epoch))
    run(body)


def test_legacy_v3_rejects_fractional_amounts_and_is_revoked_from_service_role():
    with psycopg.connect(DSN) as conn:
        assert conn.execute(
            "SELECT has_function_privilege('service_role','public.ada_consume_action_bundle_v3(uuid,text,timestamptz,jsonb,jsonb,text,jsonb,jsonb)','EXECUTE')"
        ).fetchone()[0] is False
        assert conn.execute(
            "SELECT has_function_privilege('service_role','public.ada_accept_action_v4(jsonb)','EXECUTE')"
        ).fetchone()[0] is True
        src = conn.execute(
            "SELECT prosrc FROM pg_proc WHERE proname='ada_consume_action_bundle_v3'").fetchone()[0]
        assert "amount_minor must be a non-negative JSON integer" in src


def test_concurrent_double_spend_accepts_exactly_one():
    async def body(env: Env):
        chain, _ = env.chain(ceilings=((10, 1000), (8, 800), (1, 500)))
        claim = await env.epoch()
        results = await asyncio.gather(*(env.accept(chain, epoch=claim) for _ in range(6)), return_exceptions=True)
        accepted = [r for r in results if isinstance(r, dict)]
        assert len(accepted) == 1
        assert all(isinstance(r, LedgerRejected) for r in results if not isinstance(r, dict))
    run(body)


def test_nonce_replay_is_detected():
    async def body(env: Env):
        chain, _ = env.chain()
        nonce = uuid.uuid4().hex
        await env.accept(chain, nonce=nonce)
        with pytest.raises(ReplayDetected):
            await env.accept(chain, nonce=nonce)
    run(body)


def test_cross_tenant_root_is_not_trusted():
    async def body(env: Env):
        other = new_tenant(DSN)
        chain, _ = env.chain()
        with pytest.raises(RequestDenied) as exc:
            await env.ledger.accept_request(
                tenant_id=other, consumer_id=CONSUMER, delegation_chain=chain,
                action={"action": "payment:create", "resource": "account:123", "audience": "payments-api"},
                verification=verification_record(other, CONSUMER), nonce=uuid.uuid4().hex,
                nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
                epoch_claim=RevocationEpochClaim(0, int(datetime.now(UTC).timestamp())),
            )
        assert exc.value.reason == "root_authority_not_trusted"
    run(body)


# ----------------------------------------------------------------------------- H3: identity revocation


@pytest.mark.parametrize("target", ["ancestor_delegation", "intermediate_principal", "delegatee_key", "root_key", "consumer_workload", "terminal_agent"])
def test_revoking_any_dependency_blocks_acceptance(target):
    async def body(env: Env):
        chain, signers = env.chain()
        digest = {
            "ancestor_delegation": delegation_digest(chain[0]),
            "intermediate_principal": principal_subject_digest("agent:b"),
            "delegatee_key": key_subject_digest(signers[2].public_jwk()),
            "root_key": key_subject_digest(env.root.public_jwk()),
            "consumer_workload": principal_subject_digest(CONSUMER),
            "terminal_agent": principal_subject_digest("agent:c"),
        }[target]
        await env.accept(chain)
        await revoke(env.ledger, env.tenant, digest)
        with pytest.raises(LedgerRejected) as exc:
            await env.accept(chain)
        assert exc.value.reason == "revoked"
    run(body)


def test_revocation_between_acceptance_and_execution_blocks_the_claim():
    async def body(env: Env):
        chain, signers = env.chain()
        receipt = await env.accept(chain)
        await revoke(env.ledger, env.tenant, key_subject_digest(signers[1].public_jwk()))
        await ack_all(env.ledger, env.tenant, CONSUMER, env.ack)
        with pytest.raises(LedgerRejected):
            await env.claim(receipt, "agent:c")
        with psycopg.connect(DSN) as conn:
            assert conn.execute("SELECT count(*) FROM public.ada_action_execution_attempts WHERE tenant_id=%s", (env.tenant,)).fetchone()[0] == 0
    run(body)


def test_execution_rechecks_delegation_expiry_and_execution_window():
    async def body(env: Env):
        chain, _ = env.chain()
        short = await env.accept(chain, execute_within_seconds=1)
        await asyncio.sleep(1.2)
        with pytest.raises(LedgerRejected):
            await env.claim(short, "agent:c")
        now = datetime.now(UTC)
        expiring, _ = env.chain(overrides={2: {"expires_at": int(now.timestamp()) + 2}})
        receipt = await env.accept(expiring)
        await asyncio.sleep(2.2)
        with pytest.raises(LedgerRejected):
            await env.claim(receipt, "agent:c")
    run(body)


def test_receipts_from_the_legacy_path_cannot_be_executed():
    async def body(env: Env):
        jti = "legacy-" + uuid.uuid4().hex
        digest = "b" * 64
        with psycopg.connect(DSN) as conn:
            conn.execute(
                "INSERT INTO public.ada_accepted_actions(tenant_id,action_jti,action_digest,agent_id,delegation_digest) VALUES(%s,%s,%s,'agent:c',%s)",
                (env.tenant, jti, digest, "c" * 64))
            conn.execute(
                """INSERT INTO public.ada_action_receipt_context(tenant_id,action_jti,action_digest,action_record_json,parameters_json,
                     parameters_digest,delegation_digests,verification_json,verification_digest,evidence_digest)
                   VALUES(%s,%s,%s,%s::jsonb,'{}'::jsonb,%s,%s::jsonb,'{}'::jsonb,%s,%s)""",
                (env.tenant, jti, digest, json.dumps({"action_digest": digest, "principal_subject": "agent:c",
                                                      "oauth_client_id": "agent-client", "audience": "payments-api"}),
                 sha256_json({}), json.dumps(["c" * 64]), "d" * 64, "e" * 64))
        await ack_all(env.ledger, env.tenant, CONSUMER, env.ack)
        with pytest.raises(LedgerRejected) as exc:
            await env.claim({"action_jti": jti, "action_digest": digest}, "agent:c")
        assert "receipt_not_hardened" in str(exc.value.__cause__)
    run(body)


# ----------------------------------------------------------------------------- per-request epoch


def test_per_request_revocation_epoch_is_required_current_and_fresh():
    async def body(env: Env):
        chain, _ = env.chain()
        with pytest.raises(LedgerRejected) as missing:
            await env.accept(chain, epoch=None)
        assert missing.value.reason == "revocation_epoch_required"
        seen = await env.epoch()
        await revoke(env.ledger, env.tenant, "9" * 64)
        await ack_all(env.ledger, env.tenant, CONSUMER, env.ack)
        with pytest.raises(LedgerRejected) as gap:
            await env.accept(chain, epoch=seen)
        assert gap.value.reason == "revocation_epoch_gap"
        current = await env.epoch()
        stale = RevocationEpochClaim(current.epoch, current.observed_at - 30)
        with pytest.raises(LedgerRejected) as old:
            await env.accept(chain, epoch=stale)
        assert old.value.reason == "revocation_epoch_stale"
        future = RevocationEpochClaim(current.epoch, current.observed_at + 3600)
        with pytest.raises(LedgerRejected):
            await env.accept(chain, epoch=future)
        await env.accept(chain, epoch=await env.epoch())
    run(body)


def test_unacknowledged_revocation_blocks_acceptance_for_the_consumer():
    async def body(env: Env):
        chain, _ = env.chain()
        await revoke(env.ledger, env.tenant, "8" * 64)
        claim = await env.ledger.get_revocation_epoch(tenant_id=env.tenant)
        with pytest.raises(LedgerRejected) as exc:
            await env.accept(chain, epoch=claim)
        assert exc.value.reason == "consumer_revocation_stale"
    run(body)


# ----------------------------------------------------------------------------- 0.17 behaviours, re-proven on the hardened path


def test_workload_identity_evidence_must_match_the_consumer_and_be_unexpired():
    async def body(env: Env):
        chain, _ = env.chain()
        epoch = (await env.epoch()).as_json()
        mismatched = raw_v4(env, chain, epoch=epoch)
        mismatched["verification"]["spiffe_identity"]["spiffe_id"] = "spiffe://example.org/other"
        with pytest.raises(psycopg.errors.RaiseException, match="workload_identity_invalid"):
            call_v4(mismatched)
        expired = raw_v4(env, chain, epoch=epoch)
        expired["verification"]["spiffe_identity"]["svid_expires_at"] = int(datetime.now(UTC).timestamp()) - 1
        with pytest.raises(psycopg.errors.RaiseException, match="workload_identity_invalid"):
            call_v4(expired)
    run(body)


def test_accepted_actions_form_a_hash_linked_chain_per_agent_and_delegation():
    async def body(env: Env):
        chain, _ = env.chain()
        first = await env.accept(chain)
        second = await env.accept(chain)
        assert first["previous_action_digest"] is None
        assert second["previous_action_digest"] == first["action_digest"]
    run(body)


def test_execution_claim_completion_replay_evidence_and_legacy_revocation_table():
    from ada_ledger.evidence import verify_execution_evidence_bundle

    async def body(env: Env):
        chain, _ = env.chain()
        one = await env.accept(chain, amount=125, currency="USD")
        two = await env.accept(chain, amount=125, currency="USD")
        claim = await env.claim(one, "agent:c")
        assert claim["status"] == "claimed" and claim["receipt_context"]["action_jti"] == one["action_jti"]
        done = await env.ledger.complete_action_execution(
            tenant_id=env.tenant, action_jti=one["action_jti"], status="succeeded", result={"payment_id": "sim-1"})
        assert done["status"] == "succeeded"
        with pytest.raises(ReplayDetected):
            await env.claim(one, "agent:c")
        bundle = await env.ledger.get_execution_evidence_bundle(tenant_id=env.tenant, action_jti=one["action_jti"])
        verified = verify_execution_evidence_bundle(bundle)
        assert verified["valid"] is True and verified["verified_receipts"][0]["event_count"] == 2
        with pytest.raises(LedgerRejected):
            await env.claim(two, "agent:someone-else")
        with psycopg.connect(DSN) as conn:  # legacy compatibility table still blocks execution
            conn.execute(
                """INSERT INTO public.ada_revocations(tenant_id,subject_type,subject_digest,authority_key_id,
                     reason_code,effective_at,revocation_jws) VALUES(%s,'delegation',%s,'root-key',
                     'operator_action',clock_timestamp(),'test-signed-revocation-object')""",
                (env.tenant, delegation_digest(chain[2])))
        with pytest.raises(LedgerRejected):
            await env.claim(two, "agent:c")
        with pytest.raises(LedgerRejected) as exc:
            await env.accept(chain)
        assert exc.value.reason == "revoked"
    run(body)


@pytest.mark.parametrize("service_role", [False, True])
def test_execution_preview_rolls_back_and_checks_real_claim_conditions(service_role):
    async def body(env: Env):
        chain, _ = env.chain()
        receipt = await env.accept(chain, amount=125, currency="USD")
        args = {
            "tenant_id": env.tenant, "action_jti": receipt["action_jti"],
            "action_digest": receipt["action_digest"], "principal_subject": "agent:c",
            "oauth_client_id": "agent-client", "executor_id": CONSUMER,
            "allowed_audiences": ["payments-api"],
        }
        for _ in range(2):
            context = await env.ledger.preview_action_execution(**args)
            assert context["action_jti"] == receipt["action_jti"]
        before = await env.ledger.get_execution_evidence_bundle(tenant_id=env.tenant, action_jti=receipt["action_jti"])
        assert before["attempt"] is None and before["events"] == []
        assert (await env.claim(receipt, "agent:c"))["status"] == "claimed"
        with pytest.raises(ReplayDetected):
            await env.ledger.preview_action_execution(**args)

        second = await env.accept(chain)
        args.update(action_jti=second["action_jti"], action_digest=second["action_digest"])
        with pytest.raises(LedgerRejected):
            await env.ledger.preview_action_execution(**{**args, "principal_subject": "agent:other"})
        await revoke(env.ledger, env.tenant, delegation_digest(chain[0]))
        await ack_all(env.ledger, env.tenant, CONSUMER, env.ack)
        with pytest.raises(LedgerRejected):
            await env.ledger.preview_action_execution(**args)
    run(body, service_role=service_role)


def test_trusted_pep_evaluates_over_https_and_executes_through_gateway(tmp_path):
    import secrets
    import socket
    import ssl
    import subprocess

    import httpx2
    import uvicorn
    from test_enterprise_authorization import executor_svid

    from ada_ledger._mcp_identity import ADAE_SCOPE_EXECUTE, McpPrincipal
    from ada_ledger.authzen_http import AuthzenCaller, create_authzen_app
    from ada_ledger.execution import ExecutionGateway

    cert, key = tmp_path / "test.pem", tmp_path / "test.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True)
    tls = ssl.create_default_context(cafile=str(cert))

    class Adapter:
        action_name = "payment:create"
        audiences = frozenset({"payments-api"})

        def __init__(self):
            self.effects = 0

        async def execute(self, **kwargs):
            self.effects += 1
            return {"simulated": True, "resource": kwargs["resource"]}

    async def body(env: Env):
        chain, _ = env.chain()
        params = {}
        evidence = {"parameters": params, "parameters_digest": sha256_json(params), "executor_spiffe_id": CONSUMER}

        async def reserve():
            verification = verification_record(env.tenant, CONSUMER)
            material = {**evidence, "attempt": uuid.uuid4().hex}
            verification.update(result_json=material, result_digest=sha256_json(material))
            return await env.ledger.accept_request(
                tenant_id=env.tenant, consumer_id=CONSUMER, delegation_chain=chain,
                action={"action": "payment:create", "resource": "account:123", "audience": "payments-api",
                        "amount_minor": 125, "currency": "USD", "principal_subject": "agent:c",
                        "oauth_client_id": "agent-client", "request_id": uuid.uuid4().hex,
                        "expires_at": chain[-1]["payload"]["expires_at"], "parameters": params},
                verification=verification, nonce=uuid.uuid4().hex,
                nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5), epoch_claim=await env.epoch(),
            )

        principal = McpPrincipal(env.tenant, "agent:c", "agent-client", frozenset({ADAE_SCOPE_EXECUTE}))
        adapter = Adapter()
        gateway = ExecutionGateway(ledger=env.ledger, executor_svid=executor_svid(),
                                   executor_svid_audience="adae-mcp-executor", adapters=[adapter])
        token = f"Bearer {secrets.token_urlsafe(32)}"

        async def authenticate(request):
            supplied = request.headers.get("authorization", "").encode("latin-1")
            return AuthzenCaller(principal) if secrets.compare_digest(supplied, token.encode("ascii")) else None

        app = create_authzen_app(gateway=gateway, authenticate=authenticate, auth_challenge="Bearer")
        server = uvicorn.Server(uvicorn.Config(
            app, lifespan="off", http="h11", log_level="error", ssl_certfile=str(cert), ssl_keyfile=str(key),
        ))

        def request_for(receipt):
            return {
                "subject": {"type": "adae-principal", "id": "agent:c"},
                "resource": {"type": "adae-resource", "id": "account:123"},
                "action": {"name": "payment:create", "properties": {
                    "audience": "payments-api", "amount_minor": 125, "currency": "USD", "parameters": params}},
                "context": {"adae": {"action_jti": receipt["action_jti"], "action_digest": receipt["action_digest"]}},
            }

        async def execute(receipt):
            return await gateway.execute(
                principal=principal, action_jti=receipt["action_jti"], action_digest=receipt["action_digest"],
            )

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            url = f"https://127.0.0.1:{sock.getsockname()[1]}/access/v1/evaluation"
            serving = asyncio.create_task(server.serve(sockets=[sock]))
            try:
                async with asyncio.timeout(10):
                    while not server.started:
                        if serving.done():
                            await serving
                            raise RuntimeError("HTTPS test server did not start")
                        await asyncio.sleep(0.01)
                async with httpx2.AsyncClient(verify=tls, trust_env=False) as client:
                    receipt = await reserve()
                    payload = request_for(receipt)
                    assert (await client.post(url, json=payload)).status_code == 401

                    async def decide(payload):
                        result = await client.post(url, json=payload, headers={"Authorization": token})
                        assert result.status_code == 200
                        return result.json()["decision"]

                    assert await decide(payload)
                    assert await decide(payload)
                    bundle = await env.ledger.get_execution_evidence_bundle(
                        tenant_id=env.tenant, action_jti=receipt["action_jti"],
                    )
                    assert bundle["attempt"] is None and bundle["events"] == [] and adapter.effects == 0
                    assert (await execute(receipt)).status == "succeeded"
                    assert not await decide(payload)
                    with pytest.raises(ReplayDetected):
                        await execute(receipt)

                    pending = await reserve()
                    assert await decide(request_for(pending))
                    await revoke(env.ledger, env.tenant, delegation_digest(chain[0]))
                    await ack_all(env.ledger, env.tenant, CONSUMER, env.ack)
                    assert not await decide(request_for(pending))
                    with pytest.raises(LedgerRejected):
                        await execute(pending)
                    assert adapter.effects == 1
            finally:
                server.should_exit = True
                await asyncio.wait_for(serving, timeout=10)
    run(body, service_role=True)


@pytest.mark.parametrize("calls,spend,reason", [
    (1, 500, "call_ceiling_exceeded"),
    (6, 100, "spend_ceiling_exceeded"),
])
def test_two_audiences_share_one_authoritative_counter(calls, spend, reason):
    async def body(env: Env):
        names = ("payments-api", "ledger-api")
        chain, _ = env.chain(audience=names, ceilings=((calls, spend),))
        epoch = await env.epoch()
        with pytest.raises(RequestDenied) as error:
            await env.accept(chain, epoch=epoch)
        assert error.value.reason == "count_holder_not_established"
        pools = [PostgresLedger(DSN, receipt_signer=RECEIPT_SIGNER, min_size=1, max_size=3,
                                tenant_count_scopes={env.tenant: names}) for _ in names]
        try:
            for pool in pools:
                await pool.open()
            clients = [Env(pool, env.tenant, env.root, env.ack) for pool in pools]
            results = await asyncio.gather(*(
                clients[i % 2].accept(chain, audience=names[i % 2], epoch=epoch, amount=100, currency="USD")
                for i in range(6)
            ), return_exceptions=True)
            assert sum(isinstance(r, dict) for r in results) == 1, results
            assert sum(isinstance(r, LedgerRejected) and r.reason == reason for r in results) == 5, results
            with psycopg.connect(DSN) as conn:
                rows = conn.execute(
                    "SELECT calls, spend_minor FROM public.ada_delegation_usage WHERE tenant_id=%s",
                    (env.tenant,),
                ).fetchall()
            assert rows == [(1, 100)] * len(chain)
        finally:
            for pool in pools:
                await pool.close()
    run(body)
