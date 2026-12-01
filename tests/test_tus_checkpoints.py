from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ada_ledger.tus_checkpoints import (
    PostgresTusCheckpointStore,
    TusCheckpointBusy,
    TusCheckpointConflict,
    TusCheckpointIntegrityError,
    TusCheckpointLost,
)

DSN = os.environ.get("ADA_TEST_DATABASE_URL")
MIGRATION = Path(__file__).parents[1] / "migrations" / "20261201233434_adae_tus_upload_checkpoints_v1.sql"


@pytest.fixture
def checkpoint_database():
    import psycopg
    from psycopg import sql

    if not DSN:
        pytest.skip("set ADA_TEST_DATABASE_URL for PostgreSQL checkpoint integration tests")
    policy = "ada_tus_checkpoint_test_scope"
    with psycopg.connect(DSN) as conn:
        conn.execute(MIGRATION.read_text(encoding="utf-8"))
        role, = conn.execute("SELECT current_user").fetchone()
        conn.execute(sql.SQL("DROP POLICY IF EXISTS {} ON public.ada_tus_upload_checkpoints").format(sql.Identifier(policy)))
        conn.execute(
            sql.SQL("CREATE POLICY {} ON public.ada_tus_upload_checkpoints FOR ALL TO {} USING (true) WITH CHECK (true)")
            .format(sql.Identifier(policy), sql.Identifier(role))
        )
    tenant = f"tus-check-{uuid.uuid4().hex[:16]}"
    yield DSN, tenant
    with psycopg.connect(DSN) as conn:
        conn.execute(
            "DELETE FROM public.ada_tus_upload_checkpoints WHERE tenant_id = %s",
            (tenant,),
        )
        conn.execute(sql.SQL("DROP POLICY IF EXISTS {} ON public.ada_tus_upload_checkpoints").format(sql.Identifier(policy)))


def _store(dsn: str, key: bytes | None = None) -> PostgresTusCheckpointStore:
    return PostgresTusCheckpointStore(dsn, key or b"k" * 32, lease_seconds=90, require_tls=False)


def test_postgres_checkpoint_survives_worker_restart_and_fences_stale_owner(checkpoint_database):
    dsn, tenant = checkpoint_database
    first = _store(dsn)
    second = _store(dsn)
    owner_one = uuid.uuid4()
    object_key = f"v1/{tenant}/aa/{'a' * 64}/backup.enc"
    digest = "a" * 64
    total_bytes = 6 * 1024 * 1024 + 33
    upload_url = "https://project.storage.supabase.co/storage/v1/upload/resumable/session-1"
    try:
        lease_one = first.acquire(
            tenant_id=tenant, bucket_id="adae-backup-archive", object_key=object_key,
            payload_sha256=digest, payload_bytes=total_bytes, owner_id=owner_one,
        )
        assert first.get_upload_url(lease_one) is None
        first.save_session(lease_one, upload_url, datetime.now(UTC) + timedelta(hours=23))
        first.record_offset(lease_one, 6 * 1024 * 1024)
        with pytest.raises(TusCheckpointBusy):
            second.acquire(
                tenant_id=tenant, bucket_id="adae-backup-archive", object_key=object_key,
                payload_sha256=digest, payload_bytes=total_bytes, owner_id=uuid.uuid4(),
            )

        # Simulate process death: the row persists but its lease has expired.
        import psycopg

        with psycopg.connect(dsn) as conn:
            conn.execute(
                """
                UPDATE public.ada_tus_upload_checkpoints
                SET lease_expires_at = now() - interval '1 second'
                WHERE tenant_id = %s AND object_key = %s
                """,
                (tenant, object_key),
            )

        owner_two = uuid.uuid4()
        lease_two = second.acquire(
            tenant_id=tenant, bucket_id="adae-backup-archive", object_key=object_key,
            payload_sha256=digest, payload_bytes=total_bytes, owner_id=owner_two,
        )
        assert lease_two.fence > lease_one.fence
        assert lease_two.offset == 6 * 1024 * 1024
        assert second.get_upload_url(lease_two) == upload_url
        assert upload_url.encode() not in _read_ciphertext(dsn, tenant, object_key)

        with pytest.raises(TusCheckpointLost):
            first.record_offset(lease_one, total_bytes)

        second.record_offset(lease_two, total_bytes)
        second.mark_complete(lease_two)
        lease_three = first.acquire(
            tenant_id=tenant, bucket_id="adae-backup-archive", object_key=object_key,
            payload_sha256=digest, payload_bytes=total_bytes, owner_id=uuid.uuid4(),
        )
        assert lease_three.state == "complete"
        assert lease_three.offset == total_bytes
        assert not lease_three.has_session
    finally:
        first.close()
        second.close()


def _read_ciphertext(dsn: str, tenant: str, object_key: str) -> bytes:
    import psycopg

    with psycopg.connect(dsn) as conn:
        row = conn.execute(
            """
            SELECT upload_url_ciphertext
            FROM public.ada_tus_upload_checkpoints
            WHERE tenant_id = %s AND object_key = %s
            """,
            (tenant, object_key),
        ).fetchone()
    assert row and row[0]
    return bytes(row[0])


def test_checkpoint_rejects_content_collision_and_wrong_encryption_key(checkpoint_database):
    dsn, tenant = checkpoint_database
    first = _store(dsn, b"a" * 32)
    wrong_key_store = _store(dsn, b"b" * 32)
    object_key = f"v1/{tenant}/bb/{'b' * 64}/wal.enc"
    digest = "b" * 64
    owner = uuid.uuid4()
    try:
        lease = first.acquire(
            tenant_id=tenant, bucket_id="adae-backup-archive", object_key=object_key,
            payload_sha256=digest, payload_bytes=128, owner_id=owner,
        )
        first.save_session(
            lease,
            "https://project.storage.supabase.co/storage/v1/upload/resumable/session-2",
            datetime.now(UTC) + timedelta(hours=1),
        )
        with pytest.raises(TusCheckpointIntegrityError):
            wrong_key_store.get_upload_url(lease)
        first.release(lease)
        with pytest.raises(TusCheckpointConflict):
            wrong_key_store.acquire(
                tenant_id=tenant, bucket_id="adae-backup-archive", object_key=object_key,
                payload_sha256="c" * 64, payload_bytes=128, owner_id=uuid.uuid4(),
            )
    finally:
        first.close()
        wrong_key_store.close()


def test_production_checkpoint_store_requires_explicit_tls_mode():
    with pytest.raises(ValueError, match="explicitly require TLS"):
        PostgresTusCheckpointStore(
            "postgresql://user:password@localhost:5432/db",
            b"x" * 32,
        )
