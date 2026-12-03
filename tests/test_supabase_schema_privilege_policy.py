from pathlib import Path


def test_bootstrap_security_checks_require_schema_usage_and_postgres_ownership() -> None:
    sql = (Path(__file__).resolve().parents[1] / 'tests' / 'supabase_bootstrap_security_checks.sql').read_text()
    assert "has_schema_privilege('anon', 'public', 'USAGE')" in sql
    assert "has_schema_privilege('authenticated', 'public', 'USAGE')" in sql
    assert "relowner <> (SELECT oid FROM pg_roles WHERE rolname='postgres')" in sql
    assert "proowner <> (SELECT oid FROM pg_roles WHERE rolname='postgres')" in sql
