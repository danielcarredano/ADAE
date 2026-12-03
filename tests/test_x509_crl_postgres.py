from __future__ import annotations

import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from ada_ledger.x509_crl import X509CrlValidationError, X509CrlVerifier
from ada_ledger.x509_crl_postgres import PostgresX509CrlStateStore


class _Cursor:
    def __init__(self, rows=()):
        self._rows = list(rows)

    def fetchall(self):
        return self._rows


class _Connection:
    def __init__(self, *, ssl_in_use: bool, rows=()):
        self.info = type("Info", (), {"ssl_in_use": ssl_in_use})()
        self.rows = rows
        self.statements = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def execute(self, query, params=None):
        self.statements.append((query, params))
        return _Cursor(self.rows)


def test_postgres_crl_store_requires_full_certificate_verification():
    with pytest.raises(ValueError, match="sslmode=verify-full"):
        PostgresX509CrlStateStore("postgresql://unused")


def test_postgres_crl_store_requires_tls_before_reading_state():
    connection = _Connection(ssl_in_use=False)
    store = PostgresX509CrlStateStore(
        "postgresql://unused?sslmode=verify-full",
        connection_factory=lambda *_args, **_kwargs: connection,
    )
    with pytest.raises(X509CrlValidationError, match="not protected by TLS"):
        store.load()
    assert connection.statements == []


def test_postgres_crl_store_decodes_exact_high_water_rows():
    issuer = "a" * 64
    digest = "b" * 64
    connection = _Connection(
        ssl_in_use=True,
        rows=[(issuer, "730750818665451459101842416358141509827966271487", digest)],
    )
    store = PostgresX509CrlStateStore(
        "postgresql://unused?sslmode=verify-full",
        connection_factory=lambda *_args, **_kwargs: connection,
    )
    assert store.load() == {
        issuer: (730750818665451459101842416358141509827966271487, digest)
    }


def test_postgres_crl_store_rejects_malformed_database_rows():
    connection = _Connection(ssl_in_use=True, rows=[("not-a-fingerprint", "1", "b" * 64)])
    store = PostgresX509CrlStateStore(
        "postgresql://unused?sslmode=verify-full",
        connection_factory=lambda *_args, **_kwargs: connection,
    )
    with pytest.raises(X509CrlValidationError, match="invalid fingerprint"):
        store.load()


def test_crl_verifier_rejects_two_configured_persistent_backends(monkeypatch):
    monkeypatch.setenv("ADAE_SPIFFE_X509_CRL_STATE_FILE", "/var/lib/adae/crl/state.json")
    monkeypatch.setenv(
        "ADAE_SPIFFE_X509_CRL_STATE_DATABASE_URL",
        "postgresql://runtime:secret@db.example.invalid/adae",
    )
    with pytest.raises(X509CrlValidationError, match="only one CRL state backend"):
        X509CrlVerifier.from_environment()


def _database_store():
    dsn = os.environ["ADAE_CRL_TEST_DATABASE_URL"]
    return PostgresX509CrlStateStore(dsn, require_tls=False)


@pytest.fixture
def postgres_store():
    dsn = os.environ.get("ADAE_CRL_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set ADAE_CRL_TEST_DATABASE_URL to a disposable migrated PostgreSQL database")
    store = _database_store()
    # Fail with a clear error if the integration stage forgot to apply the migration.
    store.load()
    return store


def _issuer() -> str:
    return secrets.token_hex(32)


def _digest() -> str:
    return secrets.token_hex(32)


def test_postgres_crl_state_is_monotonic_and_survives_new_store_instances(postgres_store):
    issuer = _issuer()
    first = _digest()
    second = _digest()

    assert postgres_store.update_monotonic({issuer: (10, first)})[issuer] == (10, first)
    assert _database_store().load()[issuer] == (10, first)
    assert _database_store().update_monotonic({issuer: (10, first)})[issuer] == (10, first)

    with pytest.raises(X509CrlValidationError, match="rollback"):
        _database_store().update_monotonic({issuer: (9, _digest())})

    with pytest.raises(X509CrlValidationError, match="equivocation"):
        _database_store().update_monotonic({issuer: (10, second)})

    assert _database_store().update_monotonic({issuer: (11, second)})[issuer] == (11, second)


def test_postgres_crl_multi_issuer_update_is_atomic_on_conflict(postgres_store):
    new_issuer = _issuer()
    seeded_issuer = _issuer()
    seeded_digest = _digest()
    postgres_store.update_monotonic({seeded_issuer: (50, seeded_digest)})

    with pytest.raises(X509CrlValidationError, match="rollback"):
        _database_store().update_monotonic(
            {
                new_issuer: (1, _digest()),
                seeded_issuer: (49, _digest()),
            }
        )

    assert new_issuer not in _database_store().load()
    assert _database_store().load()[seeded_issuer] == (50, seeded_digest)


def test_postgres_crl_concurrent_hosts_never_lower_the_shared_high_water(postgres_store):
    issuer = _issuer()
    start = Barrier(12)

    def publish(number: int):
        start.wait(timeout=10)
        try:
            state = _database_store().update_monotonic({issuer: (number, f"{number:064x}")})
            return ("accepted", state[issuer])
        except X509CrlValidationError as exc:
            if "rollback" not in str(exc):
                raise
            return ("rejected", number)

    with ThreadPoolExecutor(max_workers=12) as executor:
        outcomes = list(executor.map(publish, range(1, 13)))

    assert any(status == "accepted" and value[0] == 12 for status, value in outcomes)
    assert _database_store().load()[issuer] == (12, f"{12:064x}")


def test_postgres_crl_state_functions_are_not_executable_by_anon(postgres_store):
    import psycopg

    dsn = os.environ["ADAE_CRL_TEST_DATABASE_URL"]
    with psycopg.connect(dsn) as connection, connection.transaction():
        connection.execute("SET LOCAL ROLE anon")
        with pytest.raises(psycopg.errors.InsufficientPrivilege), connection.transaction():
            connection.execute(
                "SELECT * FROM public.adae_x509_crl_state_load_v1()"
            )
        with pytest.raises(psycopg.errors.InsufficientPrivilege), connection.transaction():
            connection.execute(
                "SELECT * FROM adae_private.x509_crl_high_water"
            )


def test_x509_crl_verifier_uses_shared_database_state_across_restarts(postgres_store):
    issuer = _issuer()
    first_digest = _digest()
    second_digest = _digest()

    first_host = X509CrlVerifier(state_store=postgres_store)
    first_host._commit_updates({issuer: (7, first_digest)})

    restarted_host = X509CrlVerifier(state_store=_database_store())
    with pytest.raises(X509CrlValidationError, match="rollback"):
        restarted_host._commit_updates({issuer: (6, _digest())})

    restarted_host._commit_updates({issuer: (8, second_digest)})
    third_host = X509CrlVerifier(state_store=_database_store())
    with pytest.raises(X509CrlValidationError, match="equivocation"):
        third_host._commit_updates({issuer: (8, _digest())})


def test_postgres_crl_service_role_uses_only_the_guarded_rpc_boundary(postgres_store):
    import json

    import psycopg

    dsn = os.environ["ADAE_CRL_TEST_DATABASE_URL"]
    issuer = _issuer()
    digest = _digest()
    with psycopg.connect(dsn) as connection, connection.transaction():
        connection.execute("SET LOCAL ROLE service_role")
        rows = connection.execute(
            "SELECT issuer_identity_digest, crl_number::text, crl_fingerprint "
            "FROM public.adae_x509_crl_state_update_v1(%s::jsonb)",
            (json.dumps([{"issuer_identity_digest": issuer, "crl_number": 1, "crl_fingerprint": digest}]),),
        ).fetchall()
        assert (issuer, "1", digest) in rows
        with pytest.raises(psycopg.errors.InsufficientPrivilege), connection.transaction():
            connection.execute("SELECT * FROM adae_private.x509_crl_high_water")
