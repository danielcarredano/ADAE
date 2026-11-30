from __future__ import annotations

import asyncio
import json
import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ada_ledger.postgres import LedgerConflict, LedgerRejected, PostgresLedger
from ada_ledger.revocation_delivery import RevocationFreshnessError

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
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute(fixture_sql)
        conn.execute(migration_sql)
        conn.execute(distributed_migration_sql)
        conn.execute(exact_ack_migration_sql)
        conn.execute(atomic_revocation_migration_sql)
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
            revocation = await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="a" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="b" * 64, signed_event="signed-revocation-event-0001",
            )
            ack_id = await ledger.append_revocation_ack(
                tenant_id=tenant_id, event_digest="b" * 64, consumer_id="consumer-1",
                consumer_epoch=revocation["epoch"], ack_digest="c" * 64,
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

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=2)
        await ledger.open()
        try:
            first = await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=0, revoked_digest="a" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="b" * 64, signed_event="signed-revocation-event-0001",
            )
            second = await ledger.append_revocation_event(
                tenant_id=tenant_id, expected_epoch=first["epoch"], revoked_digest="c" * 64,
                reason_code="operator_action", effective_at=datetime.now(UTC),
                event_digest="d" * 64, signed_event="signed-revocation-event-0002",
            )
            pending = await ledger.list_pending_revocation_events(
                tenant_id=tenant_id, consumer_id="consumer-a", limit=10
            )
            assert [event.epoch for event in pending] == [1, 2]
            status = await ledger.get_revocation_freshness(
                tenant_id=tenant_id, consumer_id="consumer-a"
            )
            assert status.current_epoch == 2
            assert status.acknowledged_epoch == 0
            assert status.pending_epoch == 1
            with pytest.raises(RevocationFreshnessError):
                status.assert_fresh(max_cache_age_seconds=5)

            # A receipt for epoch 1 cannot claim that it applied epoch 2.
            with psycopg.connect(DSN) as conn, pytest.raises(psycopg.Error) as wrong_epoch, conn.transaction():
                conn.execute(
                        """INSERT INTO public.ada_revocation_delivery_acks(
                          tenant_id,event_digest,consumer_id,consumer_epoch,ack_digest,signed_ack
                        ) VALUES(%s,%s,'consumer-a',2,%s,'signed-acknowledgement-wrong-epoch')""",
                        (tenant_id, "b" * 64, "e" * 64),
                    )
            assert wrong_epoch.value.sqlstate == "23514"

            await ledger.append_revocation_ack(
                tenant_id=tenant_id, event_digest="d" * 64, consumer_id="consumer-a",
                consumer_epoch=second["epoch"], ack_digest="f" * 64,
                signed_ack="signed-acknowledgement-event-two",
            )
            # Out-of-order acknowledgement of epoch 2 does not advance the prefix.
            status = await ledger.get_revocation_freshness(
                tenant_id=tenant_id, consumer_id="consumer-a"
            )
            assert status.acknowledged_epoch == 0
            assert status.pending_epoch == 1

            await ledger.append_revocation_ack(
                tenant_id=tenant_id, event_digest="b" * 64, consumer_id="consumer-a",
                consumer_epoch=first["epoch"], ack_digest="1" * 64,
                signed_ack="signed-acknowledgement-event-one",
            )
            status = await ledger.require_revocation_freshness(
                tenant_id=tenant_id, consumer_id="consumer-a", max_cache_age_seconds=5
            )
            assert status.current_epoch == 2
            assert status.acknowledged_epoch == 2
            assert status.pending_epoch is None
            assert await ledger.list_pending_revocation_events(
                tenant_id=tenant_id, consumer_id="consumer-a", limit=10
            ) == []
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

            await ledger.append_revocation_ack(
                tenant_id=tenant_id, event_digest=event["event_digest"],
                consumer_id=consumer_id, consumer_epoch=event["epoch"],
                ack_digest="e" * 64, signed_ack="signed-consumer-acknowledgement-atomic-0001",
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
