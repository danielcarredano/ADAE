"""Exercise rollback and retry through the real Quickstart migration runner."""
from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict

ROOT = Path(__file__).resolve().parents[1]
RECEIPTS = "20261203044000_v4_attested_receipts.sql"


def test_quickstart_rolls_back_schema_when_recording_fails(tmp_path):
    base = os.environ.get("ADA_TEST_BASE_DATABASE_URL")
    if not base:
        pytest.skip("set ADA_TEST_BASE_DATABASE_URL for the disposable Quickstart database")

    dbname = f"adae_quickstart_test_{uuid4().hex}"
    database = sql.Identifier(dbname)
    with psycopg.connect(base, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(database))
        try:
            _verify_migration_recovery(base, dbname, tmp_path)
        finally:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(database))


def _verify_migration_recovery(base, dbname, tmp_path):
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (tmp_path / "database").symlink_to(ROOT / "database", target_is_directory=True)
    target = ROOT / "migrations" / RECEIPTS
    for migration in sorted(target.parent.glob("*.sql")):
        if migration != target:
            (migrations / migration.name).symlink_to(migration)

    params = conninfo_to_dict(base, dbname=dbname)
    env = os.environ | {"ADAE_ROOT": str(tmp_path)}
    for key in ("host", "port", "user", "password", "dbname", "sslmode"):
        if key in params:
            env["PGDATABASE" if key == "dbname" else f"PG{key.upper()}"] = params[key]

    def migrate():
        return subprocess.run(
            ["sh", str(ROOT / "docker/postgres/migrate.sh")],
            env=env,
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )

    with psycopg.connect(**params, autocommit=True) as conn:
        conn.execute((ROOT / "tests/supabase_bootstrap_prelude.sql").read_text())
        initial = migrate()
        assert initial.returncode == 0, initial.stderr
        conn.execute(
            "ALTER TABLE adae_quickstart.applied ADD CONSTRAINT simulated_record_failure "
            "CHECK (name NOT LIKE '%v4_attested_receipts.sql')"
        )
        (migrations / RECEIPTS).symlink_to(target)
        failed = migrate()
        assert failed.returncode != 0
        assert "simulated_record_failure" in failed.stderr

        trigger = "SELECT EXISTS (SELECT FROM pg_trigger WHERE tgname = 'ada_guard_authorization')"
        tracking = "SELECT sha256, applied_at FROM adae_quickstart.applied WHERE name = %s"
        name = (f"migrations/{RECEIPTS}",)
        assert conn.execute(trigger).fetchone() == (False,)
        assert conn.execute(tracking, name).fetchone() is None

        conn.execute("ALTER TABLE adae_quickstart.applied DROP CONSTRAINT simulated_record_failure")
        retry = migrate()
        assert retry.returncode == 0, retry.stderr
        assert conn.execute(trigger).fetchone() == (True,)
        recorded = conn.execute(tracking, name).fetchone()
        assert recorded is not None
        assert recorded[0] == hashlib.sha256(target.read_bytes()).hexdigest()

        replay = migrate()
        assert replay.returncode == 0, replay.stderr
        assert conn.execute(tracking, name).fetchone() == recorded

        # Simulate a volume left behind by the old runner after its inner COMMIT.
        conn.execute("DELETE FROM adae_quickstart.applied WHERE name = %s", name)
        recovered = migrate()
        assert recovered.returncode == 0, recovered.stderr
        assert conn.execute(tracking, name).fetchone()[0] == recorded[0]
        assert conn.execute(
            "SELECT count(*) FROM pg_trigger WHERE tgname IN "
            "('ada_guard_authorization', 'ada_guard_execution', 'ada_lock_legacy_revocation')"
        ).fetchone() == (3,)
