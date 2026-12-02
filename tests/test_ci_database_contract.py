from pathlib import Path


def test_ci_requires_postgres_17_database_before_integration_tests() -> None:
    workflow = (Path(__file__).resolve().parents[1] / '.github' / 'workflows' / 'ci.yml').read_text()
    assert 'Require PostgreSQL 17 test database' in workflow
    assert 'ADA_TEST_DATABASE_URL' in workflow
    assert 'server_version_num' in workflow
    assert 'must be PostgreSQL 17' in workflow
