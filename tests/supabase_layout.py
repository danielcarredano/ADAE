"""Create throwaway PostgreSQL databases with the 0.20 Supabase schema layout.

The ADAE baseline is a current-state schema snapshot. Historical migrations are
then applied in lexical order, exactly as the local bootstrap script does.
"""
from __future__ import annotations

import os
import uuid
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
PRELUDE = Path(__file__).with_name("supabase_bootstrap_prelude.sql")
SNAPSHOT = ROOT / "database" / "baselines" / "adae_public_schema_snapshot.sql"
MIGRATIONS = ROOT / "migrations"


def migration_files() -> list[Path]:
    return sorted(MIGRATIONS.glob("*.sql"))


def _with_database(dsn: str, database: str) -> str:
    parts = urlsplit(dsn)
    return urlunsplit((parts.scheme, parts.netloc, "/" + database, parts.query, parts.fragment))


def apply_layout(conn, *, include_migrations: bool = True, upto: str | None = None) -> list[str]:
    applied: list[str] = []
    conn.execute(PRELUDE.read_text())
    conn.execute(SNAPSHOT.read_text())
    applied.append(SNAPSHOT.name)
    if include_migrations:
        for path in migration_files():
            if upto is not None and path.name > upto:
                break
            conn.execute(path.read_text())
            applied.append(path.name)
    return applied


def create_layout_database(base_dsn: str, *, prefix: str = "adae_021_layout", upto: str | None = None) -> str:
    import psycopg

    name = f"{prefix}_{os.getpid()}_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(base_dsn, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
        admin.execute(f'ALTER DATABASE "{name}" SET search_path TO "$user", public, extensions')
    dsn = _with_database(base_dsn, name)
    with psycopg.connect(dsn, autocommit=True) as conn:
        apply_layout(conn, upto=upto)
    return dsn


def drop_layout_database(base_dsn: str, dsn: str) -> None:
    import psycopg

    name = urlsplit(dsn).path.lstrip("/")
    with psycopg.connect(base_dsn, autocommit=True) as admin:
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
