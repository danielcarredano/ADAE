"""CI smoke for the Supabase baseline. Requires a new, empty, disposable database."""

from pathlib import Path

import psycopg
from psycopg.conninfo import make_conninfo
from test_postgres_concurrency import DSN, exercise_execution_role


def main():
    root = Path(__file__).resolve().parents[1]
    with psycopg.connect(DSN) as db:
        if (
            db.execute("SELECT current_database()").fetchone()[0]
            != "adae_baseline_test"
        ):
            raise ValueError("use a fresh disposable adae_baseline_test database")
        if db.execute(
            "SELECT to_regnamespace('auth'),to_regclass('public.ada_tenants')"
        ).fetchone() != (None, None):
            raise ValueError("database is not empty")
        fixture = (root / "tests/postgres_fixture.sql").read_text()
        db.execute(
            fixture[
                fixture.index("DO $$") : fixture.index(
                    "CREATE TABLE IF NOT EXISTS public.ada_tenants"
                )
            ]
        )
        db.execute(
            (root / "database/baselines/adae_public_schema_snapshot.sql").read_text()
        )
    with psycopg.connect(DSN, autocommit=True) as db:
        for path in sorted((root / "migrations").glob("*.sql")):
            if not path.name.startswith("202611300001_"):
                db.execute(path.read_text())
        db.execute("GRANT USAGE ON SCHEMA extensions,auth TO service_role")
    exercise_execution_role(make_conninfo(DSN, options="-c role=service_role"))


if __name__ == "__main__":
    main()
