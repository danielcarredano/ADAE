from pathlib import Path


def test_ci_requires_postgres_17_database_before_integration_tests() -> None:
    workflow = (Path(__file__).resolve().parents[1] / '.github' / 'workflows' / 'ci.yml').read_text()
    assert 'Require PostgreSQL 17 test database' in workflow
    assert 'ADA_TEST_DATABASE_URL' in workflow
    assert 'server_version_num' in workflow
    assert 'must be PostgreSQL 17' in workflow


def test_crypto_policy_postgres_integration_runs_in_fresh_supabase_layout() -> None:
    workflow = (Path(__file__).resolve().parents[1] / '.github' / 'workflows' / 'ci.yml').read_text()
    expected = "tests/test_conformance.py " + "\\" + "\n" + "            tests/test_crypto_policy_postgres.py"
    assert expected in workflow
    assert "ada_ledger/sql/migrations/20261210055000_adae_crypto_policy_state_v1.sql" in workflow
