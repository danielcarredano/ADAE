from pathlib import Path


def test_ci_requires_postgres_17_database_before_integration_tests() -> None:
    workflow = (Path(__file__).resolve().parents[1] / '.github' / 'workflows' / 'ci.yml').read_text()
    assert 'Require PostgreSQL 17 test database' in workflow
    assert 'ADA_TEST_DATABASE_URL' in workflow
    assert 'server_version_num' in workflow
    assert 'must be PostgreSQL 17' in workflow


def test_crypto_policy_postgres_integration_runs_in_fresh_supabase_layout() -> None:
    workflow = (Path(__file__).resolve().parents[1] / '.github' / 'workflows' / 'ci.yml').read_text()
    start = workflow.index("      - name: Run 0.21 H1-H6, v4, dual-layer binding, RLS/ACL and evidence tests")
    end = workflow.index("      - name: Verify encrypted PostgreSQL PITR", start)
    database_step = workflow[start:end]

    assert "ADA_TEST_BASE_DATABASE_URL:" in database_step
    assert 'export ADA_TEST_DATABASE_URL="$ADA_TEST_INTEGRATION_DATABASE_URL"' in database_step
    assert 'export ADA_TEST_SCHEMA_DSN="$ADA_TEST_INTEGRATION_DATABASE_URL"' in database_step
    assert "import psycopg" in database_step
    assert "PostgreSQL persistence test prerequisites verified" in database_step
    assert "tests/test_conformance.py" in database_step
    assert "tests/test_crypto_policy_postgres.py" in database_step
    crypto_tests = (Path(__file__).resolve().parent / "test_crypto_policy_postgres.py").read_text()
    assert 'DSN = os.getenv("ADA_TEST_SCHEMA_DSN")' in crypto_tests
    assert "ada_ledger/sql/migrations/20261210055000_adae_crypto_policy_state_v1.sql" in workflow
