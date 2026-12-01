from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import multiprocessing
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.canonical_json import sha256_json
from ada_ledger.postgres import (
    LedgerConflict,
    LedgerRejected,
    PostgresLedger,
    ReplayDetected,
)
from ada_ledger.revocation_delivery import (
    RevocationFreshnessError,
    RevocationPropagationWorker,
    create_revocation_ack_jws,
)

try:
    import psycopg
except ImportError:  # local unit-test environments may omit the database extra
    psycopg = None

DSN = os.getenv("ADA_TEST_DATABASE_URL")
if not DSN or psycopg is None:
    pytest.skip("set ADA_TEST_DATABASE_URL and install psycopg to run PostgreSQL integration tests", allow_module_level=True)


@pytest.fixture(scope="module", autouse=True)
def prepare_database():
    assert DSN
    fixture_sql = Path(__file__).with_name("postgres_fixture.sql").read_text()
    migration_sql = Path(__file__).parents[1].joinpath("migrations", "202611300001_shared_postgres_ledger_v2.sql").read_text()
    distributed_migration_sql = Path(__file__).parents[1].joinpath("migrations", "202611300002_distributed_delegation_revocation_transparency.sql").read_text()
    exact_ack_migration_sql = Path(__file__).parents[1].joinpath("migrations", "202611300003_revocation_ack_exact_epoch.sql").read_text()
    atomic_revocation_migration_sql = Path(__file__).parents[1].joinpath("migrations", "202611300004_atomic_revocation_action_linearization.sql").read_text()
    durable_outbox_migration_sql = Path(__file__).parents[1].joinpath("migrations", "202611300005_revocation_consumer_outbox_v1.sql").read_text()
    execution_enforcement_migration_sql = Path(__file__).parents[1].joinpath("migrations", "202611300006_execution_enforcement_v1.sql").read_text()
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute(fixture_sql)
        conn.execute(migration_sql)
        conn.execute(distributed_migration_sql)
        conn.execute(exact_ack_migration_sql)
        conn.execute(atomic_revocation_migration_sql)
        conn.execute(durable_outbox_migration_sql)
        conn.execute(execution_enforcement_migration_sql)
    yield


def new_tenant() -> str:
    user_id = uuid.uuid4()
    tenant_id = uuid.uuid4()
    with psycopg.connect(DSN) as conn:
        conn.execute(
            "INSERT INTO auth.users(id,aud,role,email,encrypted_password,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) "
            "VALUES(%s,'authenticated','authenticated',%s,'','{}'::jsonb,'{}'::jsonb,now(),now())",
            (user_id, f"{user_id}@example.invalid"),
        )
        conn.execute(
            "INSERT INTO public.ada_tenants(id,display_name,created_by) VALUES(%s,%s,%s)",
            (tenant_id, f"test-{tenant_id}", user_id),
        )
    return str(tenant_id)


def new_consumer_jwk(key_id: str):
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_jwk = {
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": key_id,
        "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
    }
    return private, public_jwk


def call_bundle(tenant_id: str, nonce: str, agent: str, child_digest: str, action_jti: str,
                action_digest: str, delegations: list[dict], barrier: threading.Barrier | None = None):
    action = [{
        "jti": action_jti,
        "action_digest": action_digest,
        "agent_id": agent,
        "delegation_digest": child_digest,
        "previous_action_digest": None,
        "amount_minor": 0,
    }]
    if barrier:
        barrier.wait(timeout=10)
    with psycopg.connect(DSN) as conn, conn.transaction():
        verification = {
            "bundle_digest": "bundle-test-digest",
            "profile_version": "adae-test-v1",
            "trust_policy_version": "policy-test-v1",
            "result_digest": "verification-test-digest",
            "result_json": {},
            "spiffe_identity": {
                "spiffe_id": "test-consumer",
                "svid_expires_at": int((datetime.now(UTC) + timedelta(minutes=5)).timestamp()),
                "svid_audience": ["adae-action-api"],
            }
        }
        cur = conn.execute(
            "SELECT public.ada_consume_action_bundle_v3(%s,%s,%s,%s::jsonb,%s::jsonb,%s,'[]'::jsonb,%s::jsonb)",
            (tenant_id, nonce, datetime.now(UTC) + timedelta(minutes=5),
             json.dumps(action), json.dumps(delegations), "test-consumer", json.dumps(verification)),
        )
        return cur.fetchone()[0]


def test_concurrent_workers_cannot_exceed_shared_parent_call_budget():
    tenant_id = new_tenant()
    barrier = threading.Barrier(2)
    # Distinct child chains share one signed parent delegation. Their chain locks
    # are independent; the common parent usage row must serialize the budget race.
    bundles = [
        ("agent-A", "child-A", "jti-A", "digest-A"),
        ("agent-B", "child-B", "jti-B", "digest-B"),
    ]

    def run(item):
        agent, child, jti, digest = item
        path = [{"delegation_digest": "root-shared", "max_calls": 1},
                {"delegation_digest": child, "max_calls": 5}]
        try:
            call_bundle(tenant_id, f"nonce-{jti}-0123456789", agent, child, jti, digest, path, barrier)
            return "accepted"
        except psycopg.Error as exc:
            return getattr(exc, "sqlstate", "unknown")

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(run, bundles))

    assert results.count("accepted") == 1
    assert results.count("P0001") == 1
    with psycopg.connect(DSN) as conn:
        assert conn.execute("SELECT calls FROM public.ada_delegation_usage WHERE tenant_id=%s AND delegation_digest='root-shared'", (tenant_id,)).fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM public.ada_accepted_actions WHERE tenant_id=%s", (tenant_id,)).fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM public.ada_request_nonces WHERE tenant_id=%s", (tenant_id,)).fetchone()[0] == 1


def test_concurrent_reuse_of_nonce_accepts_exactly_one_bundle():
    tenant_id = new_tenant()
    barrier = threading.Barrier(2)
    bundles = [
        ("agent-X", "child-X", "jti-X", "digest-X"),
        ("agent-Y", "child-Y", "jti-Y", "digest-Y"),
    ]

    def run(item):
        agent, child, jti, digest = item
        path = [{"delegation_digest": child, "max_calls": 4}]
        try:
            call_bundle(tenant_id, "shared-nonce-0123456789abcdef", agent, child, jti, digest, path, barrier)
            return "accepted"
        except psycopg.Error as exc:
            return getattr(exc, "sqlstate", "unknown")

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(run, bundles))
    assert results.count("accepted") == 1
    assert results.count("23505") == 1
    with psycopg.connect(DSN) as conn:
        assert conn.execute("SELECT count(*) FROM public.ada_accepted_actions WHERE tenant_id=%s", (tenant_id,)).fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM public.ada_request_nonces WHERE tenant_id=%s", (tenant_id,)).fetchone()[0] == 1



def test_revocation_epoch_rpc_is_monotonic_and_rejects_stale_writer():
    tenant_id = new_tenant()
    first_digest = "a" * 64
    second_digest = "b" * 64
    with psycopg.connect(DSN) as conn:
        first = conn.execute(
            "SELECT public.ada_append_revocation_event(%s,0,%s,'operator_action',now(),%s,%s::text)",
            (tenant_id, "c" * 64, first_digest, "signed-revocation-event-0001"),
        ).fetchone()[0]
        assert conn.execute(
            "SELECT epoch FROM public.ada_revocation_epochs WHERE tenant_id=%s", (tenant_id,)
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT epoch FROM public.ada_revocation_events WHERE tenant_id=%s AND event_digest=%s",
            (tenant_id, first_digest),
        ).fetchone()[0] == 1
        assert first["epoch"] == 1
        with pytest.raises(psycopg.Error) as exc, conn.transaction():
            conn.execute(
                    "SELECT public.ada_append_revocation_event(%s,0,%s,'operator_action',now(),%s,%s::text)",
                    (tenant_id, "d" * 64, second_digest, "signed-revocation-event-0002"),
                )
        assert exc.value.sqlstate == "40001"
        second = conn.execute(
            "SELECT public.ada_append_revocation_event(%s,1,%s,'operator_action',now(),%s,%s::text)",
            (tenant_id, "d" * 64, second_digest, "signed-revocation-event-0002"),
        ).fetchone()[0]
        assert second["epoch"] == 2
        assert second["previous_epoch_digest"] == first_digest


def test_merkle_leaf_rpc_allocates_contiguous_indices_and_rejects_stale_writer():
    tenant_id = new_tenant()
    with psycopg.connect(DSN) as conn:
        first = conn.execute(
            "SELECT public.ada_append_merkle_leaf(%s,0,%s,'action',%s)",
            (tenant_id, "1" * 64, "2" * 64),
        ).fetchone()[0]
        assert first["leaf_index"] == 0 and first["tree_size"] == 1
        with pytest.raises(psycopg.Error) as exc, conn.transaction():
            conn.execute(
                "SELECT public.ada_append_merkle_leaf(%s,0,%s,'action',%s)",
                (tenant_id, "3" * 64, "4" * 64),
            )
        assert exc.value.sqlstate == "40001"
        second = conn.execute(
            "SELECT public.ada_append_merkle_leaf(%s,1,%s,'action',%s)",
            (tenant_id, "3" * 64, "4" * 64),
        ).fetchone()[0]
        assert second["leaf_index"] == 1 and second["tree_size"] == 2


def test_delegation_graph_rejects_cycles_under_tenant_lock():
    tenant_id = new_tenant()
    edges = [("1" * 64, "2" * 64, "a" * 64), ("2" * 64, "3" * 64, "b" * 64)]
    with psycopg.connect(DSN) as conn:
        for parent, child, edge_digest in edges:
            conn.execute(
                "INSERT INTO public.ada_delegation_edges(tenant_id,parent_delegation_digest,child_delegation_digest,parent_issuer,child_subject,edge_digest) VALUES(%s,%s,%s,'issuer','subject',%s)",
                (tenant_id, parent, child, edge_digest),
            )
        with pytest.raises(psycopg.Error) as exc, conn.transaction():
            conn.execute(
                    "INSERT INTO public.ada_delegation_edges(tenant_id,parent_delegation_digest,child_delegation_digest,parent_issuer,child_subject,edge_digest) VALUES(%s,%s,%s,'issuer','subject',%s)",
                    (tenant_id, "3" * 64, "1" * 64, "c" * 64),
                )
        assert exc.value.sqlstate == "23514"


def test_revocation_ack_must_cover_event_epoch_and_is_append_only():
    tenant_id = new_tenant()
    event_digest = "e" * 64
    with psycopg.connect(DSN) as conn:
        conn.execute(
            "SELECT public.ada_append_revocation_event(%s,0,%s,'operator_action',now(),%s,%s::text)",
            (tenant_id, "f" * 64, event_digest, "signed-revocation-event-0001"),
        )
        with pytest.raises(psycopg.Error) as exc, conn.transaction():
            conn.execute(
                    "INSERT INTO public.ada_revocation_delivery_acks(tenant_id,event_digest,consumer_id,consumer_epoch,ack_digest,signed_ack) VALUES(%s,%s,'consumer-a',0,%s,'signed-acknowledgement-0001')",
                    (tenant_id, event_digest, "1" * 64),
                )
        assert exc.value.sqlstate == "23514"
        with pytest.raises(psycopg.Error) as future_epoch, conn.transaction():
            conn.execute(
                "INSERT INTO public.ada_revocation_delivery_acks(tenant_id,event_digest,consumer_id,consumer_epoch,ack_digest,signed_ack) VALUES(%s,%s,'consumer-b',2,%s,'signed-acknowledgement-0002')",
                (tenant_id, event_digest, "3" * 64),
            )
        assert future_epoch.value.sqlstate == "23514"
        conn.execute(
            "INSERT INTO public.ada_revocation_delivery_acks(tenant_id,event_digest,consumer_id,consumer_epoch,ack_digest,signed_ack) VALUES(%s,%s,'consumer-a',1,%s,'signed-acknowledgement-0001')",
            (tenant_id, event_digest, "2" * 64),
        )
        with pytest.raises(psycopg.Error) as mutation, conn.transaction():
            conn.execute(
                    "UPDATE public.ada_revocation_delivery_acks SET consumer_epoch=2 WHERE tenant_id=%s AND event_digest=%s",
                    (tenant_id, event_digest),
                )
        assert mutation.value.sqlstate == "P0001"


def test_witness_checkpoint_chain_requires_previous_digest_and_increasing_size():
    tenant_id = new_tenant()
    first_digest = "a" * 64
    with psycopg.connect(DSN) as conn:
        conn.execute(
            "SELECT public.ada_append_merkle_leaf(%s,0,%s,'action',%s)",
            (tenant_id, "f" * 64, "1" * 64),
        )
        conn.execute(
            "INSERT INTO public.ada_witness_checkpoints(tenant_id,tree_size,root_hash,checkpoint_digest,witness_id,witness_key_id,signature,signed_at) VALUES(%s,1,%s,%s,'witness-1','key-1','signature-value-0001',now())",
            (tenant_id, "b" * 64, first_digest),
        )
        with pytest.raises(psycopg.Error) as exc, conn.transaction():
            conn.execute(
                    "INSERT INTO public.ada_witness_checkpoints(tenant_id,tree_size,root_hash,previous_checkpoint_digest,checkpoint_digest,witness_id,witness_key_id,signature,signed_at) VALUES(%s,2,%s,%s,%s,'witness-1','key-1','signature-value-0002',now())",
                    (tenant_id, "c" * 64, "d" * 64, "e" * 64),
                )
        assert exc.value.sqlstate == "23514"
        conn.execute(
            "SELECT public.ada_append_merkle_leaf(%s,1,%s,'action',%s)",
            (tenant_id, "2" * 64, "3" * 64),
        )
        conn.execute(
            "INSERT INTO public.ada_witness_checkpoints(tenant_id,tree_size,root_hash,previous_checkpoint_digest,checkpoint_digest,witness_id,witness_key_id,signature,signed_at) VALUES(%s,2,%s,%s,%s,'witness-1','key-1','signature-value-0002',now())",
            (tenant_id, "c" * 64, first_digest, "e" * 64),
        )


def test_new_evidence_tables_are_tenant_read_scoped_for_authenticated_users():
    tenant_a = new_tenant()
    tenant_b = new_tenant()
    user_id = uuid.uuid4()
    with psycopg.connect(DSN) as conn:
        conn.execute(
            "INSERT INTO auth.users(id,aud,role,email,encrypted_password,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) VALUES(%s,'authenticated','authenticated',%s,'','{}'::jsonb,'{}'::jsonb,now(),now())",
            (user_id, f"{user_id}@example.invalid"),
        )
        conn.execute(
            "INSERT INTO public.ada_tenant_memberships(tenant_id,user_id,role) VALUES(%s,%s,'viewer')",
            (tenant_a, user_id),
        )
        for tenant_id, child_digest, edge_digest in ((tenant_a, "2" * 64, "4" * 64), (tenant_b, "3" * 64, "5" * 64)):
            conn.execute(
                "INSERT INTO public.ada_delegation_edges(tenant_id,parent_delegation_digest,child_delegation_digest,parent_issuer,child_subject,edge_digest) VALUES(%s,%s,%s,'issuer','subject',%s)",
                (tenant_id, "1" * 64, child_digest, edge_digest),
            )
    with psycopg.connect(DSN) as conn:
        conn.execute("SET ROLE authenticated")
        conn.execute("SELECT set_config('request.jwt.claim.sub', %s, false)", (str(user_id),))
        visible = conn.execute("SELECT DISTINCT tenant_id FROM public.ada_delegation_edges").fetchall()
        assert {str(row[0]) for row in visible} == {tenant_a}


def test_revocation_epoch_and_merkle_index_races_are_serialized_across_connections():
    tenant_id = new_tenant()

    def append_revocation(item):
        event_digest, revoked_digest, barrier = item
        barrier.wait(timeout=10)
        try:
            with psycopg.connect(DSN) as conn:
                conn.execute(
                    "SELECT public.ada_append_revocation_event(%s,0,%s,'operator_action',now(),%s,%s::text)",
                    (tenant_id, revoked_digest, event_digest, "signed-revocation-race-event-0001"),
                )
            return "accepted"
        except psycopg.Error as exc:
            return getattr(exc, "sqlstate", "unknown")

    revocation_barrier = threading.Barrier(2)
    revocation_items = [
        ("a" * 64, "b" * 64, revocation_barrier),
        ("c" * 64, "d" * 64, revocation_barrier),
    ]
    with ThreadPoolExecutor(max_workers=2) as executor:
        revocation_results = list(executor.map(append_revocation, revocation_items))
    assert revocation_results.count("accepted") == 1
    assert revocation_results.count("40001") == 1

    def append_leaf(item):
        leaf_hash_value, record_digest, barrier = item
        barrier.wait(timeout=10)
        try:
            with psycopg.connect(DSN) as conn:
                conn.execute(
                    "SELECT public.ada_append_merkle_leaf(%s,0,%s,'action',%s)",
                    (tenant_id, leaf_hash_value, record_digest),
                )
            return "accepted"
        except psycopg.Error as exc:
            return getattr(exc, "sqlstate", "unknown")

    leaf_barrier = threading.Barrier(2)
    leaf_items = [("e" * 64, "f" * 64, leaf_barrier), ("1" * 64, "2" * 64, leaf_barrier)]
    with ThreadPoolExecutor(max_workers=2) as executor:
        leaf_results = list(executor.map(append_leaf, leaf_items))
    assert leaf_results.count("accepted") == 1
    assert leaf_results.count("40001") == 1


def test_async_postgres_adapter_persists_all_distributed_evidence_records():
    tenant_id = new_tenant()

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=2)
        await ledger.open()
        try:
            edge_id = await ledger.append_delegation_edge(
                tenant_id=tenant_id, parent_delegation_digest="1" * 64,
                child_delegation_digest="2" * 64, parent_issuer="issuer",
                child_subject="subject", edge_digest="3" * 64,
            )
            hop_id = await ledger.append_hop_receipt(
                tenant_id=tenant_id, chain_digest="4" * 64, hop_index=0,
                delegation_digest="2" * 64, transport_peer_spiffe_id="spiffe://example.org/gateway",
                application_principal="service:payments", transport_connection_id="conn-1",
                binding_digest="5" * 64, receipt_digest="6" * 64,
            )
            responsibility_id = await ledger.append_responsibility_binding(
                tenant_id=tenant_id, delegation_digest="2" * 64,
                statement_digest="7" * 64, acceptance_digest="8" * 64,
                delegator_key_id="delegator-key", delegatee_key_id="delegatee-key",
                terms_digest="9" * 64, terms_version="terms-v1",
                statement_jws="signed-delegator-statement-0001",
                acceptance_jws="signed-delegatee-acceptance-0001",
            )
            _, consumer_jwk = new_consumer_jwk("consumer-key-1")
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id="consumer-1",
                display_name="Consumer One", key_id="consumer-key-1",
                public_jwk=consumer_jwk,
            )
            await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="a" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="b" * 64, signed_event="signed-revocation-event-0001",
            )
            claims = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id="consumer-1",
                worker_id="distributed-evidence-test", batch_size=10, lease_seconds=60,
            )
            assert len(claims) == 1
            ack_id = await ledger.complete_revocation_delivery(
                claim=claims[0], ack_digest="c" * 64,
                signed_ack="signed-consumer-acknowledgement-0001",
            )
            leaf = await ledger.append_merkle_leaf(
                tenant_id=tenant_id, expected_tree_size=0, leaf_hash_value="d" * 64,
                record_kind="revocation_event", record_digest="b" * 64,
            )
            checkpoint_id = await ledger.append_witness_checkpoint(
                tenant_id=tenant_id, tree_size=leaf["tree_size"], root_hash="e" * 64,
                previous_checkpoint_digest=None, checkpoint_digest_value="f" * 64,
                witness_id="witness-1", witness_key_id="witness-key-1",
                signature="witness-signature-value-0001", signed_at=datetime.now(UTC),
            )
            with pytest.raises(LedgerConflict):
                await ledger.append_revocation_event(
                    tenant_id=tenant_id, expected_epoch=0, revoked_digest="1" * 64,
                    reason_code="operator_action", effective_at=datetime.now(UTC),
                    event_digest="2" * 64, signed_event="signed-revocation-event-0002",
                )
            with pytest.raises(LedgerConflict):
                await ledger.append_merkle_leaf(
                    tenant_id=tenant_id, expected_tree_size=0, leaf_hash_value="3" * 64,
                    record_kind="action", record_digest="4" * 64,
                )
            return edge_id, hop_id, responsibility_id, ack_id, checkpoint_id
        finally:
            await ledger.close()

    identifiers = asyncio.run(run())
    assert all(identifiers)


def test_revocation_delivery_requires_contiguous_exact_epoch_acknowledgements():
    tenant_id = new_tenant()
    consumer_id = "consumer-a"
    _, consumer_jwk = new_consumer_jwk("consumer-key-a")

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=2)
        await ledger.open()
        try:
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Consumer A", key_id="consumer-key-a",
                public_jwk=consumer_jwk,
            )
            active_keys = await ledger.get_active_revocation_consumer_keys(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert set(active_keys) == {"consumer-key-a"}
            await ledger.set_revocation_consumer_key_status(
                tenant_id=tenant_id, consumer_id=consumer_id,
                key_id="consumer-key-a", status="retired",
            )
            with pytest.raises(LedgerRejected, match="no active trusted acknowledgement keys"):
                await ledger.get_active_revocation_consumer_keys(
                    tenant_id=tenant_id, consumer_id=consumer_id
                )
            await ledger.set_revocation_consumer_key_status(
                tenant_id=tenant_id, consumer_id=consumer_id,
                key_id="consumer-key-a", status="active",
            )
            active_keys = await ledger.get_active_revocation_consumer_keys(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert set(active_keys) == {"consumer-key-a"}
            first = await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="a" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="b" * 64, signed_event="signed-revocation-event-0001",
            )
            await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=first["epoch"], revoked_digest="c" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="d" * 64, signed_event="signed-revocation-event-0002",
            )
            claims = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="watermark-test-worker", batch_size=10, lease_seconds=60,
            )
            assert [claim.event.epoch for claim in claims] == [1]
            status = await ledger.get_revocation_freshness(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert status.current_epoch == 2
            assert status.acknowledged_epoch == 0
            assert status.pending_epoch == 1
            with pytest.raises(RevocationFreshnessError):
                status.assert_fresh(max_cache_age_seconds=5)

            # An acknowledgement for epoch 1 cannot claim that it applied epoch 2.
            with psycopg.connect(DSN) as conn, pytest.raises(psycopg.Error) as wrong_epoch, conn.transaction():
                conn.execute(
                    """INSERT INTO public.ada_revocation_delivery_acks(
                      tenant_id,event_digest,consumer_id,consumer_epoch,ack_digest,signed_ack
                    ) VALUES(%s,%s,'consumer-a',2,%s,'signed-acknowledgement-wrong-epoch')""",
                    (tenant_id, "b" * 64, "e" * 64),
                )
            assert wrong_epoch.value.sqlstate == "23514"

            await ledger.complete_revocation_delivery(
                claim=claims[0], ack_digest="1" * 64,
                signed_ack="signed-acknowledgement-event-one",
            )
            status = await ledger.get_revocation_freshness(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert status.acknowledged_epoch == 1
            assert status.pending_epoch == 2

            next_claim = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="watermark-test-worker", batch_size=10, lease_seconds=60,
            )
            assert len(next_claim) == 1 and next_claim[0].event.epoch == 2
            await ledger.complete_revocation_delivery(
                claim=next_claim[0], ack_digest="f" * 64,
                signed_ack="signed-acknowledgement-event-two",
            )
            status = await ledger.require_revocation_freshness(
                tenant_id=tenant_id, consumer_id=consumer_id, max_cache_age_seconds=5
            )
            assert status.current_epoch == 2
            assert status.acknowledged_epoch == 2
            assert status.pending_epoch is None
            assert await ledger.list_pending_revocation_events(
                tenant_id=tenant_id, consumer_id=consumer_id, limit=10
            ) == []
            health = await ledger.get_revocation_delivery_health(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert health.delivered_count == 2
            assert health.pending_count == 0
        finally:
            await ledger.close()

    asyncio.run(run())


def test_action_commit_is_atomically_blocked_until_verified_consumer_acknowledges_revocation():
    tenant_id = new_tenant()
    consumer_id = "spiffe://example.org/worker/checkout"
    nonce = "atomic-revocation-gate-nonce-0001"

    def verification(identity: str, expires_at: datetime) -> dict:
        return {
            "bundle_digest": "bundle-test-digest",
            "profile_version": "adae-test-v1",
            "trust_policy_version": "policy-test-v1",
            "result_digest": "verification-test-digest",
            "result_json": {},
            "spiffe_identity": {
                "spiffe_id": identity,
                "svid_expires_at": int(expires_at.timestamp()),
                "svid_audience": ["adae-action-api"],
            },
        }

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=2)
        await ledger.open()
        try:
            _, consumer_jwk = new_consumer_jwk("consumer-key-atomic")
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Checkout worker", key_id="consumer-key-atomic",
                public_jwk=consumer_jwk,
            )
            event = await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="a" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="b" * 64, signed_event="signed-revocation-event-atomic-0001",
            )
            actions = [{
                "jti": "action-atomic-1", "action_digest": "c" * 64,
                "agent_id": "agent-atomic", "delegation_digest": "d" * 64,
                "previous_action_digest": None, "amount_minor": 0,
            }]
            delegations = [{"delegation_digest": "d" * 64, "max_calls": 3}]
            request_expiry = datetime.now(UTC) + timedelta(minutes=5)

            # A current SVID is still blocked because its revocation head is not acknowledged.
            with pytest.raises(LedgerRejected, match="durable ledger policy"):
                await ledger.consume_bundle(
                    tenant_id=tenant_id, nonce=nonce, nonce_expires_at=request_expiry,
                    actions=actions, delegations=delegations, consumer_id=consumer_id,
                    verification=verification(consumer_id, request_expiry),
                )
            with psycopg.connect(DSN) as conn:
                assert conn.execute(
                    "SELECT count(*) FROM public.ada_request_nonces WHERE tenant_id=%s AND nonce=%s",
                    (tenant_id, nonce),
                ).fetchone()[0] == 0
                assert conn.execute(
                    "SELECT count(*) FROM public.ada_accepted_actions WHERE tenant_id=%s AND action_jti='action-atomic-1'",
                    (tenant_id,),
                ).fetchone()[0] == 0

            claimed = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="atomic-gate-test-worker", batch_size=10, lease_seconds=60,
            )
            assert len(claimed) == 1 and claimed[0].event.event_digest == event["event_digest"]
            await ledger.complete_revocation_delivery(
                claim=claimed[0], ack_digest="e" * 64,
                signed_ack="signed-consumer-acknowledgement-atomic-0001",
            )

            # A mismatched application identity or an expired SVID is rejected even
            # after the consumer's revocation watermark has caught up.
            with pytest.raises(LedgerRejected, match="durable ledger policy"):
                await ledger.consume_bundle(
                    tenant_id=tenant_id, nonce=nonce,
                    nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
                    actions=actions, delegations=delegations, consumer_id=consumer_id,
                    verification=verification("spiffe://example.org/worker/other", datetime.now(UTC) + timedelta(minutes=5)),
                )
            with pytest.raises(LedgerRejected, match="durable ledger policy"):
                await ledger.consume_bundle(
                    tenant_id=tenant_id, nonce=nonce,
                    nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
                    actions=actions, delegations=delegations, consumer_id=consumer_id,
                    verification=verification(consumer_id, datetime.now(UTC) - timedelta(seconds=30)),
                )

            # The same nonce is still unused. With exact epoch acknowledgement,
            # matching consumer identity, and a live SVID, the atomic action commits.
            result = await ledger.consume_bundle(
                tenant_id=tenant_id, nonce=nonce,
                nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
                actions=actions, delegations=delegations, consumer_id=consumer_id,
                verification=verification(consumer_id, datetime.now(UTC) + timedelta(minutes=5)),
            )
            assert result["accepted_actions"] == 1
        finally:
            await ledger.close()

    asyncio.run(run())


def test_revocation_outbox_lease_recovery_dead_letter_and_operator_requeue():
    tenant_id = new_tenant()
    consumer_id = "spiffe://example.org/worker/lease-test"
    _, public_jwk = new_consumer_jwk("lease-consumer-key")

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=3)
        await ledger.open()
        try:
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Lease Test Worker", key_id="lease-consumer-key",
                public_jwk=public_jwk,
            )
            await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="1" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="2" * 64, signed_event="signed-revocation-event-lease-0001",
            )

            owner_a = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="lease-worker-a", batch_size=1, lease_seconds=1,
            )
            assert len(owner_a) == 1
            assert owner_a[0].attempt_count == 1
            assert await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="lease-worker-b", batch_size=1, lease_seconds=5,
            ) == []

            await asyncio.sleep(1.1)
            owner_b = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="lease-worker-b", batch_size=1, lease_seconds=5,
            )
            assert len(owner_b) == 1
            assert owner_b[0].delivery_id == owner_a[0].delivery_id
            assert owner_b[0].attempt_count == 2

            # A late response from the expired owner cannot complete a lease
            # that has already been claimed by another worker.
            with pytest.raises(LedgerRejected, match="completion"):
                await ledger.complete_revocation_delivery(
                    claim=owner_a[0], ack_digest="3" * 64,
                    signed_ack="signed-ack-from-expired-worker-0001",
                )

            outcome = await ledger.fail_revocation_delivery(
                claim=owner_b[0], error_code="transport_timeout",
                error_digest="4" * 64, retry_after_seconds=1, max_attempts=2,
            )
            assert outcome == "dead_letter"
            health = await ledger.get_revocation_delivery_health(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert health.dead_letter_count == 1
            assert health.pending_count == 0

            with psycopg.connect(DSN) as conn:
                delivery_id = conn.execute(
                    "SELECT delivery_id FROM public.ada_revocation_delivery_outbox WHERE tenant_id=%s AND consumer_id=%s",
                    (tenant_id, consumer_id),
                ).fetchone()[0]
                outcomes = conn.execute(
                    "SELECT outcome FROM public.ada_revocation_delivery_attempts WHERE tenant_id=%s ORDER BY created_at",
                    (tenant_id,),
                ).fetchall()
                assert [row[0] for row in outcomes] == [
                    "claimed", "claimed", "dead_lettered"
                ]

            await ledger.requeue_revocation_dead_letter(
                tenant_id=tenant_id, delivery_id=str(delivery_id), operator_id="tenant-admin-123"
            )
            health = await ledger.get_revocation_delivery_health(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert health.pending_count == 1
            assert health.dead_letter_count == 0

            owner_c = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="lease-worker-c", batch_size=1, lease_seconds=60,
            )
            assert len(owner_c) == 1
            assert owner_c[0].attempt_count == 1
            await ledger.complete_revocation_delivery(
                claim=owner_c[0], ack_digest="5" * 64,
                signed_ack="signed-ack-after-operator-requeue-0001",
            )
            health = await ledger.get_revocation_delivery_health(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert health.delivered_count == 1
            assert health.pending_count == 0
            assert health.dead_letter_count == 0
        finally:
            await ledger.close()

    asyncio.run(run())


def test_revocation_outbox_claims_are_unique_across_concurrent_workers():
    tenant_id = new_tenant()
    consumer_id = "spiffe://example.org/worker/concurrency-test"
    _, public_jwk = new_consumer_jwk("concurrent-consumer-key")

    async def run():
        ledger_a = PostgresLedger(DSN, min_size=1, max_size=2)
        ledger_b = PostgresLedger(DSN, min_size=1, max_size=2)
        await ledger_a.open()
        await ledger_b.open()
        try:
            await ledger_a.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Concurrent Worker", key_id="concurrent-consumer-key",
                public_jwk=public_jwk,
            )
            await ledger_a.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="6" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="7" * 64, signed_event="signed-revocation-event-concurrent-0001",
            )
            await ledger_a.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=1, revoked_digest="8" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="9" * 64, signed_event="signed-revocation-event-concurrent-0002",
            )
            batch_a, batch_b = await asyncio.gather(
                ledger_a.claim_revocation_deliveries(
                    tenant_id=tenant_id, consumer_id=consumer_id,
                    worker_id="concurrent-worker-a", batch_size=1, lease_seconds=60,
                ),
                ledger_b.claim_revocation_deliveries(
                    tenant_id=tenant_id, consumer_id=consumer_id,
                    worker_id="concurrent-worker-b", batch_size=1, lease_seconds=60,
                ),
            )
            claims = batch_a + batch_b
            assert len(claims) == 1
            assert claims[0].event.epoch == 1
            await ledger_a.complete_revocation_delivery(
                claim=claims[0], ack_digest="a" * 64,
                signed_ack="signed-concurrent-worker-first-event-0001",
            )
            next_claim = await ledger_b.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="concurrent-worker-b", batch_size=1, lease_seconds=60,
            )
            assert len(next_claim) == 1
            assert next_claim[0].event.epoch == 2
            assert next_claim[0].delivery_id != claims[0].delivery_id
        finally:
            await ledger_a.close()
            await ledger_b.close()

    asyncio.run(run())


def test_suspended_consumer_is_backfilled_when_reactivated():
    tenant_id = new_tenant()
    consumer_id = "spiffe://example.org/worker/restart-test"
    _, public_jwk = new_consumer_jwk("restart-consumer-key")

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=2)
        await ledger.open()
        try:
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Restart Worker", key_id="restart-consumer-key",
                public_jwk=public_jwk,
            )
            await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="a" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="b" * 64, signed_event="signed-revocation-event-restart-0001",
            )
            await ledger.set_revocation_consumer_status(
                tenant_id=tenant_id, consumer_id=consumer_id, status="suspended"
            )
            await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=1, revoked_digest="c" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="d" * 64, signed_event="signed-revocation-event-restart-0002",
            )
            health = await ledger.get_revocation_delivery_health(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert health.pending_count == 1
            await ledger.set_revocation_consumer_status(
                tenant_id=tenant_id, consumer_id=consumer_id, status="active"
            )
            health = await ledger.get_revocation_delivery_health(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert health.pending_count == 2
            first_claim = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="restart-worker", batch_size=10, lease_seconds=60,
            )
            assert len(first_claim) == 1 and first_claim[0].event.epoch == 1
            await ledger.complete_revocation_delivery(
                claim=first_claim[0], ack_digest="e" * 64,
                signed_ack="signed-restart-worker-epoch-one-0001",
            )
            second_claim = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="restart-worker", batch_size=10, lease_seconds=60,
            )
            assert len(second_claim) == 1 and second_claim[0].event.epoch == 2
        finally:
            await ledger.close()

    asyncio.run(run())


def test_exhausted_expired_lease_moves_to_dead_letter_without_extra_attempt():
    tenant_id = new_tenant()
    consumer_id = "spiffe://example.org/worker/expired-final-attempt"
    _, public_jwk = new_consumer_jwk("expired-consumer-key")

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=2)
        await ledger.open()
        try:
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Expired Final Attempt", key_id="expired-consumer-key",
                public_jwk=public_jwk,
            )
            await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="f" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="0" * 64, signed_event="signed-revocation-event-final-lease-0001",
            )
            with psycopg.connect(DSN) as conn:
                conn.execute(
                    "UPDATE public.ada_revocation_delivery_outbox SET max_attempts=1 WHERE tenant_id=%s AND consumer_id=%s",
                    (tenant_id, consumer_id),
                )
            claimed = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="final-attempt-worker", batch_size=1, lease_seconds=1,
            )
            assert len(claimed) == 1 and claimed[0].attempt_count == 1
            await asyncio.sleep(1.1)
            assert await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id="recovery-worker", batch_size=1, lease_seconds=5,
            ) == []
            health = await ledger.get_revocation_delivery_health(
                tenant_id=tenant_id, consumer_id=consumer_id
            )
            assert health.dead_letter_count == 1
            with psycopg.connect(DSN) as conn:
                rows = conn.execute(
                    "SELECT outcome,worker_id,error_code FROM public.ada_revocation_delivery_attempts WHERE tenant_id=%s ORDER BY created_at",
                    (tenant_id,),
                ).fetchall()
            assert rows == [
                ("claimed", "final-attempt-worker", None),
                ("dead_lettered", "lease-expiry-reaper", "lease_expired"),
            ]
        finally:
            await ledger.close()

    asyncio.run(run())


def test_revocation_outbox_service_role_has_select_and_rpc_but_no_direct_dml():
    with psycopg.connect(DSN) as conn:
        privileges = conn.execute(
            """SELECT
              has_table_privilege('service_role','public.ada_revocation_delivery_outbox','SELECT'),
              has_table_privilege('service_role','public.ada_revocation_delivery_outbox','INSERT'),
              has_table_privilege('service_role','public.ada_revocation_delivery_outbox','UPDATE'),
              has_table_privilege('service_role','public.ada_revocation_delivery_outbox','DELETE'),
              has_table_privilege('service_role','public.ada_revocation_delivery_attempts','INSERT'),
              has_table_privilege('service_role','public.ada_revocation_delivery_acks','INSERT'),
              has_function_privilege('service_role','public.ada_claim_revocation_deliveries_v1(uuid,text,text,integer,integer)','EXECUTE'),
              has_function_privilege('service_role','public.ada_complete_revocation_delivery_v1(uuid,uuid,text,text,text,bigint,text,text)','EXECUTE'),
              has_function_privilege('service_role','public.ada_fail_revocation_delivery_v1(uuid,uuid,text,text,text,integer,integer)','EXECUTE')"""
        ).fetchone()
    assert privileges == (True, False, False, False, False, False, True, True, True)



def test_revoked_consumer_and_key_statuses_are_terminal():
    tenant_id = new_tenant()
    consumer_id = "spiffe://example.org/worker/terminal-test"
    _, public_jwk = new_consumer_jwk("terminal-key")

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=2)
        await ledger.open()
        try:
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Terminal Test", key_id="terminal-key",
                public_jwk=public_jwk,
            )
            await ledger.set_revocation_consumer_key_status(
                tenant_id=tenant_id, consumer_id=consumer_id,
                key_id="terminal-key", status="revoked",
            )
            with pytest.raises(LedgerRejected, match="key status change"):
                await ledger.set_revocation_consumer_key_status(
                    tenant_id=tenant_id, consumer_id=consumer_id,
                    key_id="terminal-key", status="active",
                )
            await ledger.set_revocation_consumer_status(
                tenant_id=tenant_id, consumer_id=consumer_id, status="revoked"
            )
            with pytest.raises(LedgerRejected, match="status change"):
                await ledger.set_revocation_consumer_status(
                    tenant_id=tenant_id, consumer_id=consumer_id, status="active"
                )
            with pytest.raises(LedgerRejected, match="no active trusted acknowledgement keys"):
                await ledger.get_active_revocation_consumer_keys(
                    tenant_id=tenant_id, consumer_id=consumer_id
                )
        finally:
            await ledger.close()

    asyncio.run(run())


def test_authorized_action_lock_serializes_revocation_check_and_action_commit():
    tenant_id = new_tenant()
    ledger = PostgresLedger(DSN)
    executor_id = "spiffe://example.org/ns/prod/adae-executor"
    delegation_digest = "d" * 64

    async def run():
        await ledger.open()
        try:
            async def consume(jti: str):
                return await ledger.consume_authorized_action(
                    tenant_id=tenant_id,
                    nonce=f"nonce-{jti}-0123456789abcdef",
                    nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
                    action={
                        "jti": jti,
                        "agent_id": "agent:payments",
                        "delegation_digest": delegation_digest,
                        "amount_minor": 25,
                        "currency": "USD",
                        "action": "payment:create",
                        "resource": "account:123",
                    },
                    delegations=[{
                        "delegation_digest": delegation_digest,
                        "max_calls": 3,
                        "max_spend_minor": 100,
                        "currency": "USD",
                    }],
                    consumer_id=executor_id,
                    revoked_digests=[delegation_digest],
                    verification={
                        "bundle_digest": sha256_json({"jti": jti}),
                        "profile_version": "adae-mcp-authorization/1",
                        "trust_policy_version": "integration-test-v1",
                        "result_digest": sha256_json({"jti": jti, "accepted": True}),
                        "result_json": {"jti": jti, "accepted": True},
                        "spiffe_identity": {
                            "spiffe_id": executor_id,
                            "svid_expires_at": int((datetime.now(UTC) + timedelta(hours=1)).timestamp()),
                            "svid_audience": ["adae-mcp-executor"],
                        },
                    },
                )

            first = await consume("authorized-action-1")
            second = await consume("authorized-action-2")
            assert first["accepted_actions"] == 1
            assert second["accepted_actions"] == 1

            await ledger.append_revocation_event(
                tenant_id=tenant_id,
                expected_epoch=0,
                revoked_digest=delegation_digest,
                reason_code="security_test",
                effective_at=datetime.now(UTC),
                event_digest=sha256_json({"event": "revoke", "tenant_id": tenant_id}),
                signed_event="test-signed-revocation-event",
            )

            with pytest.raises(LedgerRejected, match="delegation nodes are revoked"):
                await consume("authorized-action-after-revocation")
        finally:
            await ledger.close()

    asyncio.run(run())

    with psycopg.connect(DSN) as conn:
        rows = conn.execute(
            "SELECT action_jti,previous_action_digest,action_digest FROM public.ada_accepted_actions "
            "WHERE tenant_id=%s ORDER BY sequence_id",
            (tenant_id,),
        ).fetchall()
        assert [row[0] for row in rows] == ["authorized-action-1", "authorized-action-2"]
        assert rows[0][1] is None
        assert rows[1][1] == rows[0][2]
        assert conn.execute(
            "SELECT calls,spend_minor FROM public.ada_delegation_usage "
            "WHERE tenant_id=%s AND delegation_digest=%s",
            (tenant_id, delegation_digest),
        ).fetchone() == (2, 50)
        assert conn.execute(
            "SELECT count(*) FROM public.ada_request_nonces WHERE tenant_id=%s",
            (tenant_id,),
        ).fetchone()[0] == 2


def test_postgres_execution_gateway_claim_completion_replay_and_live_revocation():
    tenant_id = new_tenant()
    executor_id = "spiffe://example.org/ns/prod/execution-gateway"
    root_digest = "e" * 64
    leaf_digest = "f" * 64
    delegation_digests = [root_digest, leaf_digest]
    _, consumer_jwk = new_consumer_jwk("execution-consumer-key")
    params = {"beneficiary": "Integration test payment"}

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=3)
        await ledger.open()
        try:
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id,
                consumer_id=executor_id,
                display_name="ADAE execution integration test",
                key_id="execution-consumer-key",
                public_jwk=consumer_jwk,
            )

            async def authorize(jti: str):
                parameters_digest = sha256_json(params)
                result_json = {
                    "profile": "adae-mcp-authorization/1",
                    "tenant_id": tenant_id,
                    "principal_subject": "agent:integration-payments",
                    "oauth_client_id": "integration-agent-client",
                    "action": "payment.create",
                    "resource": "acct_integration_01",
                    "audience": "adae://payments/reference",
                    "amount_minor": 125,
                    "currency": "USD",
                    "executor_spiffe_id": executor_id,
                    "parameters": params,
                    "parameters_digest": parameters_digest,
                }
                verification = {
                    "bundle_digest": sha256_json({"jti": jti, "verification": "integration"}),
                    "profile_version": "adae-mcp-authorization/1",
                    "trust_policy_version": "integration-test-v1",
                    "result_digest": sha256_json(result_json),
                    "result_json": result_json,
                    "spiffe_identity": {
                        "spiffe_id": executor_id,
                        "svid_expires_at": int((datetime.now(UTC) + timedelta(hours=1)).timestamp()),
                        "svid_audience": ["adae://execution-gateway"],
                    },
                }
                return await ledger.consume_authorized_action(
                    tenant_id=tenant_id,
                    nonce=f"execution-nonce-{jti}-0123456789",
                    nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
                    action={
                        "jti": jti,
                        "agent_id": "agent:integration-payments",
                        "delegation_digest": leaf_digest,
                        "amount_minor": 125,
                        "currency": "USD",
                        "action": "payment.create",
                        "resource": "acct_integration_01",
                        "audience": "adae://payments/reference",
                        "principal_subject": "agent:integration-payments",
                        "oauth_client_id": "integration-agent-client",
                        "request_id": f"request-{jti}",
                        "parameters": params,
                        "parameters_digest": parameters_digest,
                    },
                    delegations=[
                        {"delegation_digest": root_digest, "max_calls": 8, "max_spend_minor": 1000, "currency": "USD"},
                        {"delegation_digest": leaf_digest, "max_calls": 8, "max_spend_minor": 1000, "currency": "USD"},
                    ],
                    consumer_id=executor_id,
                    revoked_digests=delegation_digests,
                    verification=verification,
                )

            accepted_one = await authorize("execution-action-one")
            accepted_two = await authorize("execution-action-two")
            assert accepted_one["action_digest"] != accepted_two["action_digest"]

            claim = await ledger.claim_action_execution(
                tenant_id=tenant_id,
                action_jti="execution-action-one",
                action_digest=accepted_one["action_digest"],
                principal_subject="agent:integration-payments",
                oauth_client_id="integration-agent-client",
                executor_id=executor_id,
                allowed_audiences=["adae://payments/reference"],
            )
            assert claim["status"] == "claimed"
            assert claim["receipt_context"]["action_jti"] == "execution-action-one"
            assert claim["receipt_context"]["action_record_json"]["parameters"] == params

            completed = await ledger.complete_action_execution(
                tenant_id=tenant_id,
                action_jti="execution-action-one",
                status="succeeded",
                result={"simulated": True, "payment_id": "integration-sim-payment-1"},
            )
            assert completed["status"] == "succeeded"
            with pytest.raises(ReplayDetected):
                await ledger.claim_action_execution(
                    tenant_id=tenant_id,
                    action_jti="execution-action-one",
                    action_digest=accepted_one["action_digest"],
                    principal_subject="agent:integration-payments",
                    oauth_client_id="integration-agent-client",
                    executor_id=executor_id,
                    allowed_audiences=["adae://payments/reference"],
                )

            bundle = await ledger.get_execution_evidence_bundle(
                tenant_id=tenant_id, action_jti="execution-action-one"
            )
            from ada_ledger.evidence import verify_execution_evidence_bundle

            verified = verify_execution_evidence_bundle(bundle)
            assert verified["valid"] is True
            assert verified["receipt_count"] == 1
            assert verified["verified_receipts"][0]["event_count"] == 2

            # The second accepted receipt is revoked in the legacy compatibility
            # table before execution. The claim RPC sees it under the tenant lock
            # and must not insert an attempt or permit a downstream invocation.
            with psycopg.connect(DSN) as conn:
                conn.execute(
                    """INSERT INTO public.ada_revocations(
                         tenant_id,subject_type,subject_digest,authority_key_id,
                         reason_code,effective_at,revocation_jws
                       ) VALUES(%s,'delegation',%s,'integration-root-key',
                         'operator_action',clock_timestamp(),'test-signed-revocation-object')""",
                    (tenant_id, leaf_digest),
                )
            with pytest.raises(LedgerRejected, match="execution receipt failed durable"):
                await ledger.claim_action_execution(
                    tenant_id=tenant_id,
                    action_jti="execution-action-two",
                    action_digest=accepted_two["action_digest"],
                    principal_subject="agent:integration-payments",
                    oauth_client_id="integration-agent-client",
                    executor_id=executor_id,
                    allowed_audiences=["adae://payments/reference"],
                )
            with psycopg.connect(DSN) as conn:
                assert conn.execute(
                    """SELECT count(*) FROM public.ada_action_execution_attempts
                       WHERE tenant_id=%s AND action_jti='execution-action-two'""",
                    (tenant_id,),
                ).fetchone()[0] == 0
                assert conn.execute(
                    """SELECT count(*) FROM public.ada_action_receipt_context
                       WHERE tenant_id=%s""",
                    (tenant_id,),
                ).fetchone()[0] == 2
        finally:
            await ledger.close()

    asyncio.run(run())


def test_concurrent_revocation_claims_and_duplicate_acknowledgements_are_idempotent():
    tenant_id = new_tenant()
    consumer_id = "spiffe://example.org/worker/concurrent-outbox"
    _, public_jwk = new_consumer_jwk("concurrent-outbox-key")

    async def seed():
        ledger = PostgresLedger(DSN, min_size=1, max_size=2)
        await ledger.open()
        try:
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Concurrent Outbox Worker",
                key_id="concurrent-outbox-key", public_jwk=public_jwk,
            )
            await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="a" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="b" * 64,
                signed_event="signed-revocation-event-concurrent-0001",
            )
        finally:
            await ledger.close()

    asyncio.run(seed())

    claim_barrier = threading.Barrier(2)

    def claim_as(worker_id: str):
        async def run():
            ledger = PostgresLedger(DSN, min_size=1, max_size=2)
            await ledger.open()
            try:
                claim_barrier.wait(timeout=10)
                return await ledger.claim_revocation_deliveries(
                    tenant_id=tenant_id, consumer_id=consumer_id,
                    worker_id=worker_id, batch_size=1, lease_seconds=60,
                )
            finally:
                await ledger.close()
        return asyncio.run(run())

    with ThreadPoolExecutor(max_workers=2) as executor:
        claimed_by_workers = list(executor.map(
            claim_as, ("concurrent-worker-a", "concurrent-worker-b")
        ))

    nonempty = [claims for claims in claimed_by_workers if claims]
    empty = [claims for claims in claimed_by_workers if not claims]
    assert len(nonempty) == 1
    assert len(empty) == 1
    claim = nonempty[0][0]
    assert claim.attempt_count == 1
    assert claim.worker_id in {"concurrent-worker-a", "concurrent-worker-b"}

    # Simulate a client retry after the first acknowledgement committed but its
    # response was lost: both callers submit the same lease and acknowledgement.
    complete_barrier = threading.Barrier(2)

    def complete_same_ack(_worker_number: int):
        async def run():
            ledger = PostgresLedger(DSN, min_size=1, max_size=2)
            await ledger.open()
            try:
                complete_barrier.wait(timeout=10)
                return await ledger.complete_revocation_delivery(
                    claim=claim, ack_digest="c" * 64,
                    signed_ack="signed-consumer-ack-concurrent-0001",
                )
            finally:
                await ledger.close()
        return asyncio.run(run())

    with ThreadPoolExecutor(max_workers=2) as executor:
        acknowledgement_ids = list(executor.map(complete_same_ack, (1, 2)))

    assert acknowledgement_ids[0] == acknowledgement_ids[1]
    with psycopg.connect(DSN) as conn:
        outbox = conn.execute(
            """SELECT status,attempt_count,worker_id,lease_until
               FROM public.ada_revocation_delivery_outbox
               WHERE tenant_id=%s AND consumer_id=%s""",
            (tenant_id, consumer_id),
        ).fetchone()
        assert outbox[0] == "delivered"
        assert outbox[1] == 1
        assert outbox[2] is None and outbox[3] is None
        assert conn.execute(
            """SELECT count(*) FROM public.ada_revocation_delivery_acks
               WHERE tenant_id=%s AND consumer_id=%s AND event_digest=%s""",
            (tenant_id, consumer_id, "b" * 64),
        ).fetchone()[0] == 1
        outcomes = dict(conn.execute(
            """SELECT outcome,count(*) FROM public.ada_revocation_delivery_attempts
               WHERE tenant_id=%s AND consumer_id=%s GROUP BY outcome""",
            (tenant_id, consumer_id),
        ).fetchall())
        assert outcomes == {"claimed": 1, "delivered": 1}


def test_action_acceptance_and_revocation_append_share_one_linearization_lock():
    tenant_id = new_tenant()
    consumer_id = "test-consumer"
    _, public_jwk = new_consumer_jwk("linearization-consumer-key")

    async def register_consumer():
        ledger = PostgresLedger(DSN, min_size=1, max_size=2)
        await ledger.open()
        try:
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Linearization Test Consumer",
                key_id="linearization-consumer-key", public_jwk=public_jwk,
            )
        finally:
            await ledger.close()

    asyncio.run(register_consumer())
    barrier = threading.Barrier(2)

    def accept_action():
        try:
            call_bundle(
                tenant_id=tenant_id,
                nonce="linearization-action-nonce-0001",
                agent="linearization-agent",
                child_digest="1" * 64,
                action_jti="linearization-action-jti-0001",
                action_digest="2" * 64,
                delegations=[{"delegation_digest": "1" * 64, "max_calls": 2}],
                barrier=barrier,
            )
            return "accepted"
        except psycopg.Error as exc:
            return getattr(exc, "sqlstate", "unknown")

    def append_revocation():
        barrier.wait(timeout=10)
        try:
            with psycopg.connect(DSN) as conn:
                conn.execute(
                    """SELECT public.ada_append_revocation_event(
                         %s,0,%s,'operator_action',clock_timestamp(),%s,%s::text
                       )""",
                    (tenant_id, "3" * 64, "4" * 64,
                     "signed-revocation-event-linearization-0001"),
                )
            return "appended"
        except psycopg.Error as exc:
            return getattr(exc, "sqlstate", "unknown")

    with ThreadPoolExecutor(max_workers=2) as executor:
        action_future = executor.submit(accept_action)
        revocation_future = executor.submit(append_revocation)
        action_result = action_future.result()
        revocation_result = revocation_future.result()

    assert revocation_result == "appended"
    assert action_result in {"accepted", "P0001"}

    with psycopg.connect(DSN) as conn:
        action_row = conn.execute(
            """SELECT accepted_at FROM public.ada_accepted_actions
               WHERE tenant_id=%s AND action_jti='linearization-action-jti-0001'""",
            (tenant_id,),
        ).fetchone()
        event_row = conn.execute(
            """SELECT created_at FROM public.ada_revocation_events
               WHERE tenant_id=%s AND event_digest=%s""",
            (tenant_id, "4" * 64),
        ).fetchone()
        nonce_count = conn.execute(
            """SELECT count(*) FROM public.ada_request_nonces
               WHERE tenant_id=%s AND nonce=%s""",
            (tenant_id, "linearization-action-nonce-0001"),
        ).fetchone()[0]

    if action_result == "accepted":
        assert action_row is not None
        assert nonce_count == 1
        # The action held the shared tenant lock first, so it must be durably
        # timestamped before the revocation event that acquired the lock next.
        assert action_row[0] <= event_row[0]
    else:
        assert action_row is None
        assert nonce_count == 0



def _crash_after_consumer_commit_process(
    dsn: str, tenant_id: str, consumer_id: str, worker_id: str, send_conn
) -> None:
    """Claim and commit a consumer-side effect, then die before the ADAE ACK."""
    async def run() -> None:
        ledger = PostgresLedger(dsn, min_size=1, max_size=1)
        await ledger.open()
        claims = await ledger.claim_revocation_deliveries(
            tenant_id=tenant_id, consumer_id=consumer_id,
            worker_id=worker_id, batch_size=1, lease_seconds=1,
        )
        if len(claims) != 1:
            send_conn.send({"error": f"expected one claim, got {len(claims)}"})
            return
        claim = claims[0]
        with psycopg.connect(dsn) as conn:
            inserted = conn.execute(
                """INSERT INTO public.ada_test_consumer_effects(tenant_id,event_digest)
                   VALUES(%s,%s) ON CONFLICT(tenant_id,event_digest) DO NOTHING
                   RETURNING event_digest""",
                (tenant_id, claim.event.event_digest),
            ).fetchone() is not None
        send_conn.send({"claim": claim, "effect_inserted": inserted})
        # Intentional hard process termination: no ledger.close(), no ACK, and
        # no graceful shutdown. PostgreSQL must recover from the expired lease.
        os._exit(17)

    try:
        asyncio.run(run())
    except Exception as exc:  # noqa: BLE001 - report unexpected subprocess failures to pytest
        try:
            send_conn.send({"error": f"{type(exc).__name__}: {exc}"})
        finally:
            os._exit(19)


def _recover_after_consumer_commit_process(
    dsn: str, tenant_id: str, consumer_id: str, worker_id: str, send_conn
) -> None:
    """Redeliver after a crash; downstream effect is idempotent by event ID."""
    async def run() -> None:
        ledger = PostgresLedger(dsn, min_size=1, max_size=1)
        await ledger.open()
        try:
            claims = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id=worker_id, batch_size=1, lease_seconds=10,
            )
            if len(claims) != 1:
                send_conn.send({"error": f"expected recovery claim, got {len(claims)}"})
                return
            claim = claims[0]
            with psycopg.connect(dsn) as conn:
                inserted = conn.execute(
                    """INSERT INTO public.ada_test_consumer_effects(tenant_id,event_digest)
                       VALUES(%s,%s) ON CONFLICT(tenant_id,event_digest) DO NOTHING
                       RETURNING event_digest""",
                    (tenant_id, claim.event.event_digest),
                ).fetchone() is not None
            ack = "signed-process-recovery-ack-0001"
            ack_digest = hashlib.sha256(ack.encode("ascii")).hexdigest()
            await ledger.complete_revocation_delivery(
                claim=claim, ack_digest=ack_digest, signed_ack=ack
            )
            send_conn.send({
                "attempt_count": claim.attempt_count,
                "epoch": claim.event.epoch,
                "effect_inserted": inserted,
            })
        finally:
            await ledger.close()

    try:
        asyncio.run(run())
    except Exception as exc:  # noqa: BLE001 - report unexpected subprocess failures to pytest
        try:
            send_conn.send({"error": f"{type(exc).__name__}: {exc}"})
        finally:
            os._exit(19)


def _multiprocess_claim_process(
    dsn: str, tenant_id: str, consumer_id: str, worker_id: str, barrier, send_conn
) -> None:
    """Compete for the same ordered outbox row from a separate OS process."""
    async def run() -> None:
        ledger = PostgresLedger(dsn, min_size=1, max_size=1)
        await ledger.open()
        try:
            barrier.wait(timeout=15)
            claims = await ledger.claim_revocation_deliveries(
                tenant_id=tenant_id, consumer_id=consumer_id,
                worker_id=worker_id, batch_size=1, lease_seconds=10,
            )
            send_conn.send({
                "worker_id": worker_id,
                "claims": [(claim.event.epoch, claim.delivery_id) for claim in claims],
            })
        finally:
            await ledger.close()

    try:
        asyncio.run(run())
    except Exception as exc:  # noqa: BLE001 - report unexpected subprocess failures to pytest
        try:
            send_conn.send({"error": f"{type(exc).__name__}: {exc}"})
        finally:
            os._exit(19)


def test_revocation_outbox_recovers_across_process_crash_after_consumer_commit():
    """A lost ACK may redeliver, but it must not duplicate an idempotent effect."""
    tenant_id = new_tenant()
    consumer_id = "spiffe://example.org/worker/process-crash-recovery"
    _, public_jwk = new_consumer_jwk("process-crash-consumer-key")

    async def seed() -> None:
        ledger = PostgresLedger(DSN, min_size=1, max_size=1)
        await ledger.open()
        try:
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Process Crash Recovery",
                key_id="process-crash-consumer-key", public_jwk=public_jwk,
            )
            await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0,
                revoked_digest="a" * 64, reason_code="operator_action",
                effective_at=datetime.now(UTC), event_digest="b" * 64,
                signed_event="signed-process-crash-revocation-event-0001",
            )
        finally:
            await ledger.close()

    asyncio.run(seed())
    with psycopg.connect(DSN) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS public.ada_test_consumer_effects(
                 tenant_id uuid NOT NULL, event_digest text NOT NULL,
                 PRIMARY KEY(tenant_id,event_digest))"""
        )

    ctx = multiprocessing.get_context("spawn")
    parent_conn, child_conn = ctx.Pipe(duplex=False)
    crashed = ctx.Process(
        target=_crash_after_consumer_commit_process,
        args=(DSN, tenant_id, consumer_id, "crashed-worker-process", child_conn),
    )
    crashed.start()
    child_conn.close()
    crash_result = parent_conn.recv()
    crashed.join(timeout=30)
    parent_conn.close()
    assert crashed.exitcode == 17
    assert "error" not in crash_result
    assert crash_result["effect_inserted"] is True
    stale_claim = crash_result["claim"]

    # Lease expiration fences off the crashed worker. It must not be able to
    # acknowledge the event after it has lost the lease, even before takeover.
    time.sleep(1.1)

    async def stale_ack_must_be_rejected() -> None:
        ledger = PostgresLedger(DSN, min_size=1, max_size=1)
        await ledger.open()
        try:
            with pytest.raises(LedgerRejected, match="completion"):
                await ledger.complete_revocation_delivery(
                    claim=stale_claim, ack_digest="c" * 64,
                    signed_ack="signed-stale-crashed-worker-ack-0001",
                )
        finally:
            await ledger.close()

    asyncio.run(stale_ack_must_be_rejected())

    parent_conn, child_conn = ctx.Pipe(duplex=False)
    recovered = ctx.Process(
        target=_recover_after_consumer_commit_process,
        args=(DSN, tenant_id, consumer_id, "recovery-worker-process", child_conn),
    )
    recovered.start()
    child_conn.close()
    recovery_result = parent_conn.recv()
    recovered.join(timeout=30)
    parent_conn.close()
    assert recovered.exitcode == 0
    assert "error" not in recovery_result
    assert recovery_result == {
        "attempt_count": 2,
        "epoch": 1,
        "effect_inserted": False,
    }

    with psycopg.connect(DSN) as conn:
        outbox = conn.execute(
            """SELECT status,attempt_count,worker_id,lease_until
               FROM public.ada_revocation_delivery_outbox
               WHERE tenant_id=%s AND consumer_id=%s""",
            (tenant_id, consumer_id),
        ).fetchone()
        assert outbox == ("delivered", 2, None, None)
        assert conn.execute(
            """SELECT count(*) FROM public.ada_test_consumer_effects
               WHERE tenant_id=%s AND event_digest=%s""",
            (tenant_id, "b" * 64),
        ).fetchone()[0] == 1
        assert conn.execute(
            """SELECT count(*) FROM public.ada_revocation_delivery_acks
               WHERE tenant_id=%s AND consumer_id=%s AND event_digest=%s""",
            (tenant_id, consumer_id, "b" * 64),
        ).fetchone()[0] == 1
        outcomes = conn.execute(
            """SELECT worker_id,outcome FROM public.ada_revocation_delivery_attempts
               WHERE tenant_id=%s AND consumer_id=%s ORDER BY created_at,attempt_id""",
            (tenant_id, consumer_id),
        ).fetchall()
        assert [row[0] for row in outcomes if row[1] == "claimed"] == [
            "crashed-worker-process", "recovery-worker-process"
        ]
        assert [row[1] for row in outcomes].count("delivered") == 1


def test_revocation_outbox_claims_are_exclusive_across_os_processes():
    """Separate worker processes cannot both own the same pending delivery."""
    tenant_id = new_tenant()
    consumer_id = "spiffe://example.org/worker/process-claim-race"
    _, public_jwk = new_consumer_jwk("process-race-consumer-key")

    async def seed() -> None:
        ledger = PostgresLedger(DSN, min_size=1, max_size=1)
        await ledger.open()
        try:
            await ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_id,
                display_name="Process Claim Race",
                key_id="process-race-consumer-key", public_jwk=public_jwk,
            )
            await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0,
                revoked_digest="d" * 64, reason_code="operator_action",
                effective_at=datetime.now(UTC), event_digest="e" * 64,
                signed_event="signed-process-race-event-0001",
            )
        finally:
            await ledger.close()

    asyncio.run(seed())
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(2)
    workers = []
    receivers = []
    for worker_id in ("process-race-a", "process-race-b"):
        parent_conn, child_conn = ctx.Pipe(duplex=False)
        process = ctx.Process(
            target=_multiprocess_claim_process,
            args=(DSN, tenant_id, consumer_id, worker_id, barrier, child_conn),
        )
        process.start()
        child_conn.close()
        workers.append(process)
        receivers.append(parent_conn)
    results = [receiver.recv() for receiver in receivers]
    for process in workers:
        process.join(timeout=30)
        assert process.exitcode == 0
    for receiver in receivers:
        receiver.close()
    assert all("error" not in result for result in results)
    claimed = [item for result in results for item in result["claims"]]
    assert len(claimed) == 1
    assert claimed[0][0] == 1
    assert len({delivery_id for _, delivery_id in claimed}) == 1


class _NetworkFaultAckSigner:
    def __init__(self, key_id: str) -> None:
        self.kid = key_id
        self._private_key = Ed25519PrivateKey.generate()

    def sign(self, message: bytes) -> bytes:
        return self._private_key.sign(message)

    def public_jwk(self) -> dict[str, str]:
        raw = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "kid": self.kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
        }


class _TcpRevocationConsumerBackend:
    """Test consumer with an event-keyed idempotent side-effect boundary."""

    def __init__(self, *, consumer_id: str, signer: _NetworkFaultAckSigner) -> None:
        self.consumer_id = consumer_id
        self.signer = signer
        self.received_epochs: list[int] = []
        self.delivery_counts: dict[str, int] = {}
        self.effect_counts: dict[str, int] = {}
        self._applied: set[tuple[str, str]] = set()
        self._server: asyncio.AbstractServer | None = None
        self.host = "127.0.0.1"
        self.port = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, self.host, 0)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await reader.readline()
            if not line:
                return
            request = json.loads(line)
            if request.get("consumer_id") != self.consumer_id:
                raise ValueError("consumer ID does not match this backend")
            tenant_id = request["tenant_id"]
            event_digest = request["event_digest"]
            epoch = int(request["epoch"])
            self.received_epochs.append(epoch)
            self.delivery_counts[event_digest] = self.delivery_counts.get(event_digest, 0) + 1
            idempotency_key = (tenant_id, event_digest)
            if idempotency_key not in self._applied:
                self._applied.add(idempotency_key)
                self.effect_counts[event_digest] = self.effect_counts.get(event_digest, 0) + 1
            ack = create_revocation_ack_jws(
                signer=self.signer,
                key_id=self.signer.kid,
                tenant_id=tenant_id,
                consumer_id=self.consumer_id,
                event_digest=event_digest,
                consumer_epoch=epoch,
            )
            writer.write(json.dumps({"ack": ack}, separators=(",", ":")).encode() + b"\n")
            await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass


class _TcpRevocationFaultProxy:
    """A deterministic TCP fault point between ADAE and a test consumer."""

    def __init__(self, *, backend: _TcpRevocationConsumerBackend) -> None:
        self.backend = backend
        self.partitioned = False
        self.drop_responses_once: set[str] = set()
        self.delay_responses: dict[str, float] = {}
        self._server: asyncio.AbstractServer | None = None
        self.host = "127.0.0.1"
        self.port = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, self.host, 0)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        backend_writer: asyncio.StreamWriter | None = None
        try:
            line = await client_reader.readline()
            if not line:
                return
            request = json.loads(line)
            event_digest = request["event_digest"]
            # Black-hole the request path: the TCP connection is accepted but
            # no packet is forwarded to the consumer until the client times out.
            if self.partitioned:
                await client_reader.read()
                return
            backend_reader, backend_writer = await asyncio.open_connection(
                self.backend.host, self.backend.port
            )
            backend_writer.write(line)
            await backend_writer.drain()
            response = await backend_reader.readline()
            if not response:
                return
            delay = self.delay_responses.get(event_digest, 0.0)
            if delay:
                await asyncio.sleep(delay)
            # Forward the request and let the consumer commit its idempotent
            # effect, then drop only the response to model a partition on ACK.
            if event_digest in self.drop_responses_once:
                self.drop_responses_once.remove(event_digest)
                return
            client_writer.write(response)
            await client_writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            client_writer.close()
            try:
                await client_writer.wait_closed()
            except ConnectionError:
                pass
            if backend_writer is not None:
                backend_writer.close()
                try:
                    await backend_writer.wait_closed()
                except ConnectionError:
                    pass


class _TcpRevocationConsumerAdapter:
    def __init__(self, *, consumer_id: str, proxy: _TcpRevocationFaultProxy, timeout: float = 0.12) -> None:
        self.consumer_id = consumer_id
        self.proxy = proxy
        self.timeout = timeout

    async def deliver_revocation(self, event) -> str:
        request = json.dumps({
            "tenant_id": event.tenant_id,
            "consumer_id": self.consumer_id,
            "epoch": event.epoch,
            "event_digest": event.event_digest,
        }, separators=(",", ":")).encode() + b"\n"

        async def exchange() -> str:
            reader, writer = await asyncio.open_connection(self.proxy.host, self.proxy.port)
            try:
                writer.write(request)
                await writer.drain()
                response = await reader.readline()
                if not response:
                    raise OSError("TCP consumer closed before returning the acknowledgement")
                value = json.loads(response)
                ack = value.get("ack")
                if not isinstance(ack, str):
                    raise TypeError("TCP consumer returned no acknowledgement")
                return ack
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except ConnectionError:
                    pass

        return await asyncio.wait_for(exchange(), timeout=self.timeout)


async def _wait_for_consumer_retry_due(tenant_id: str, consumer_id: str, event_digest: str) -> None:
    """Wait on PostgreSQL's persisted retry deadline, not a guessed sleep."""
    while True:
        with psycopg.connect(DSN) as conn:
            row = conn.execute(
                """SELECT min(next_attempt_at) FROM public.ada_revocation_delivery_outbox
                   WHERE tenant_id=%s AND consumer_id=%s AND event_digest=%s AND status='pending'""",
                (tenant_id, consumer_id, event_digest),
            ).fetchone()
        if not row or row[0] is None:
            raise AssertionError("expected a pending retry deadline")
        remaining = (row[0] - datetime.now(UTC)).total_seconds()
        if remaining <= 0:
            return
        await asyncio.sleep(min(remaining + 0.02, 0.25))


def test_tcp_partition_delayed_ack_and_multi_consumer_recovery_are_fail_closed_and_ordered():
    """Independent workers recover through TCP faults without cross-consumer coupling."""
    tenant_id = new_tenant()
    consumer_a = "spiffe://example.org/worker/consumer-a-partitioned"
    consumer_b = "spiffe://example.org/worker/consumer-b-delayed"
    signer_a = _NetworkFaultAckSigner("network-consumer-key-a")
    signer_b = _NetworkFaultAckSigner("network-consumer-key-b")
    digest_one = "b" * 64
    digest_two = "d" * 64

    async def run() -> None:
        seed_ledger = PostgresLedger(DSN, min_size=1, max_size=2)
        ledger_a = PostgresLedger(DSN, min_size=1, max_size=3)
        ledger_b = PostgresLedger(DSN, min_size=1, max_size=3)
        backend_a = _TcpRevocationConsumerBackend(consumer_id=consumer_a, signer=signer_a)
        backend_b = _TcpRevocationConsumerBackend(consumer_id=consumer_b, signer=signer_b)
        proxy_a = _TcpRevocationFaultProxy(backend=backend_a)
        proxy_b = _TcpRevocationFaultProxy(backend=backend_b)
        try:
            await seed_ledger.open()
            await seed_ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_a,
                display_name="Partitioned TCP Consumer", key_id=signer_a.kid,
                public_jwk=signer_a.public_jwk(),
            )
            await seed_ledger.register_revocation_consumer(
                tenant_id=tenant_id, consumer_id=consumer_b,
                display_name="Delayed TCP Consumer", key_id=signer_b.kid,
                public_jwk=signer_b.public_jwk(),
            )
            await seed_ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="a" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest=digest_one, signed_event="signed-tcp-partition-event-0001",
            )
            await seed_ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=1, revoked_digest="c" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest=digest_two, signed_event="signed-tcp-partition-event-0002",
            )
            await seed_ledger.close()

            await backend_a.start()
            await backend_b.start()
            await proxy_a.start()
            await proxy_b.start()
            proxy_a.partitioned = True
            # The second consumer has a real, bounded response delay on epoch 1.
            # It must still apply/ack epoch 1 before receiving epoch 2.
            proxy_b.delay_responses[digest_one] = 0.05

            await ledger_a.open()
            await ledger_b.open()
            adapter_a = _TcpRevocationConsumerAdapter(consumer_id=consumer_a, proxy=proxy_a)
            adapter_b = _TcpRevocationConsumerAdapter(consumer_id=consumer_b, proxy=proxy_b, timeout=1.0)

            def verify_event(event):
                return {
                    "tenant_id": event.tenant_id,
                    "subject_digest": f"sha256:{event.revoked_digest}",
                    "reason_code": event.reason_code,
                    "effective_at": int(event.effective_at.timestamp()),
                    "iss": "urn:adae:test:revocation-authority",
                    "jti": f"tcp-revocation-event-{event.epoch:04d}",
                }

            worker_a = RevocationPropagationWorker(
                ledger=ledger_a,
                consumers={consumer_a: adapter_a},
                trusted_consumer_keys={consumer_a: {signer_a.kid: signer_a.public_jwk()}},
                event_verifier=verify_event,
                max_attempts=5,
            )
            worker_b = RevocationPropagationWorker(
                ledger=ledger_b,
                consumers={consumer_b: adapter_b},
                trusted_consumer_keys={consumer_b: {signer_b.kid: signer_b.public_jwk()}},
                event_verifier=verify_event,
                max_attempts=5,
            )

            first_a, first_b = await asyncio.gather(
                worker_a.deliver_pending(
                    tenant_id=tenant_id, limit_per_consumer=10,
                    lease_seconds=10, worker_id="tcp-partition-worker-a",
                ),
                worker_b.deliver_pending(
                    tenant_id=tenant_id, limit_per_consumer=10,
                    lease_seconds=10, worker_id="tcp-delayed-worker-b",
                ),
            )
            assert first_a[0].attempted == 1
            assert first_a[0].retried == 1
            assert first_a[0].acknowledged == 0
            assert first_a[0].is_fresh is False
            assert first_b[0].attempted == 2
            assert first_b[0].acknowledged == 2
            assert first_b[0].is_fresh is True
            assert backend_a.received_epochs == []  # black-holed request never reached consumer
            assert backend_b.received_epochs == [1, 2]
            assert backend_b.effect_counts == {digest_one: 1, digest_two: 1}

            stale_a = await ledger_a.get_revocation_freshness(
                tenant_id=tenant_id, consumer_id=consumer_a
            )
            fresh_b = await ledger_b.require_revocation_freshness(
                tenant_id=tenant_id, consumer_id=consumer_b
            )
            assert stale_a.current_epoch == 2 and stale_a.acknowledged_epoch == 0
            assert fresh_b.current_epoch == fresh_b.acknowledged_epoch == 2
            with pytest.raises(RevocationFreshnessError):
                await ledger_a.require_revocation_freshness(
                    tenant_id=tenant_id, consumer_id=consumer_a
                )
            # One consumer can be current while another remains fail-closed.
            with psycopg.connect(DSN) as conn:
                states = dict(conn.execute(
                    """SELECT consumer_id,max(consumer_epoch) FROM public.ada_revocation_delivery_acks
                       WHERE tenant_id=%s GROUP BY consumer_id""",
                    (tenant_id,),
                ).fetchall())
            assert states == {consumer_b: 2}

            # Heal the network. The consumer applies epoch 1, but the proxy drops
            # the ACK response after the backend commits its idempotent effect.
            proxy_a.partitioned = False
            proxy_a.drop_responses_once.add(digest_one)
            await _wait_for_consumer_retry_due(tenant_id, consumer_a, digest_one)
            lost_ack = await worker_a.deliver_pending(
                tenant_id=tenant_id, limit_per_consumer=10,
                lease_seconds=10, worker_id="tcp-partition-worker-a",
            )
            assert lost_ack[0].attempted == 1
            assert lost_ack[0].retried == 1
            assert lost_ack[0].acknowledged == 0
            assert backend_a.received_epochs == [1]
            assert backend_a.effect_counts == {digest_one: 1}
            with pytest.raises(RevocationFreshnessError):
                await ledger_a.require_revocation_freshness(
                    tenant_id=tenant_id, consumer_id=consumer_a
                )

            # Retry after the database deadline. The event is re-delivered, but
            # the consumer's (tenant,event_digest) idempotency key prevents the
            # same external effect from occurring twice. Epoch 2 remains behind
            # epoch 1 until that exact acknowledgement is durably accepted.
            await _wait_for_consumer_retry_due(tenant_id, consumer_a, digest_one)
            recovered = await worker_a.deliver_pending(
                tenant_id=tenant_id, limit_per_consumer=10,
                lease_seconds=10, worker_id="tcp-partition-worker-a",
            )
            assert recovered[0].attempted == 2
            assert recovered[0].acknowledged == 2
            assert recovered[0].retried == 0
            assert recovered[0].is_fresh is True
            assert backend_a.received_epochs == [1, 1, 2]
            assert backend_a.delivery_counts == {digest_one: 2, digest_two: 1}
            assert backend_a.effect_counts == {digest_one: 1, digest_two: 1}
            final_a = await ledger_a.require_revocation_freshness(
                tenant_id=tenant_id, consumer_id=consumer_a
            )
            assert final_a.current_epoch == final_a.acknowledged_epoch == 2
            assert backend_b.received_epochs == [1, 2]
            assert backend_b.effect_counts == {digest_one: 1, digest_two: 1}

            with psycopg.connect(DSN) as conn:
                outbox = conn.execute(
                    """SELECT event_digest,status,attempt_count
                       FROM public.ada_revocation_delivery_outbox
                       WHERE tenant_id=%s AND consumer_id=%s ORDER BY event_digest""",
                    (tenant_id, consumer_a),
                ).fetchall()
                assert outbox == [(digest_one, "delivered", 3), (digest_two, "delivered", 1)]
                history = conn.execute(
                    """SELECT event_digest,outcome FROM public.ada_revocation_delivery_attempts
                       WHERE tenant_id=%s AND consumer_id=%s""",
                    (tenant_id, consumer_a),
                ).fetchall()
                assert sum(1 for digest, outcome in history if digest == digest_one and outcome == "retry_scheduled") == 2
                assert sum(1 for digest, outcome in history if outcome == "delivered") == 2
        finally:
            await seed_ledger.close()
            await ledger_a.close()
            await ledger_b.close()
            await proxy_a.close()
            await proxy_b.close()
            await backend_a.close()
            await backend_b.close()

    asyncio.run(run())
