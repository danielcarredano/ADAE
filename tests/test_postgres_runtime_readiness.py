from __future__ import annotations

import pytest

from ada_ledger.postgres import LedgerRejected, PostgresLedger


class Cursor:
    def __init__(self, row):
        self.row = row

    async def fetchone(self):
        return self.row


class Connection:
    def __init__(self, *, version=170000, tls=True, missing_relation=None, missing_function=None,
                 v4_service_role_exec=True, legacy_v3_service_role_exec=False):
        self.version = version
        self.tls = tls
        self.missing_relation = missing_relation
        self.missing_function = missing_function
        self.v4_service_role_exec = v4_service_role_exec
        self.legacy_v3_service_role_exec = legacy_v3_service_role_exec
        self.calls = []

    async def execute(self, statement, params=None):
        self.calls.append((statement, params))
        if "server_version_num" in statement:
            return Cursor((self.version, self.tls))
        if "to_regclass" in statement:
            name = params[0].removeprefix("public.")
            return Cursor((name != self.missing_relation,))
        if "pg_proc" in statement:
            return Cursor((params[0] != self.missing_function,))
        if "has_function_privilege" in statement:
            return Cursor((self.v4_service_role_exec, self.legacy_v3_service_role_exec))
        raise AssertionError(statement)


class Context:
    def __init__(self, connection):
        self.connection_value = connection

    async def __aenter__(self):
        return self.connection_value

    async def __aexit__(self, *args):
        return False


class Pool:
    def __init__(self, connection):
        self.connection_value = connection

    def connection(self):
        return Context(self.connection_value)


def ledger_for(connection):
    pool = Pool(connection)
    ledger = PostgresLedger(
        "postgresql://unused", pool_factory=lambda *_args, **_kwargs: pool,
    )
    return ledger, connection


@pytest.mark.asyncio
async def test_runtime_schema_preflight_checks_postgres_tls_relations_and_rpcs():
    ledger, connection = ledger_for(Connection())
    report = await ledger.assert_runtime_schema_ready(require_tls=True)
    assert report["postgres_version_num"] == 170000
    assert report["tls_active"] is True
    assert len(report["relations_checked"]) == 20
    assert len(report["functions_checked"]) == 5
    assert len(connection.calls) == 27


@pytest.mark.asyncio
async def test_runtime_schema_preflight_rejects_plaintext_database_session():
    ledger, _connection = ledger_for(Connection(tls=False))
    with pytest.raises(LedgerRejected, match="not protected by PostgreSQL TLS"):
        await ledger.assert_runtime_schema_ready(require_tls=True)


@pytest.mark.asyncio
async def test_runtime_schema_preflight_rejects_old_postgres():
    ledger, _connection = ledger_for(Connection(version=140000))
    with pytest.raises(LedgerRejected, match="PostgreSQL 15"):
        await ledger.assert_runtime_schema_ready(require_tls=False)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "missing_relation,missing_function",
    [("ada_action_execution_events", None), (None, "ada_claim_action_execution_v1")],
)
async def test_runtime_schema_preflight_lists_missing_migration_objects(missing_relation, missing_function):
    ledger, _connection = ledger_for(Connection(missing_relation=missing_relation, missing_function=missing_function))
    with pytest.raises(LedgerRejected, match="migrations are incomplete"):
        await ledger.assert_runtime_schema_ready(require_tls=False)


@pytest.mark.asyncio
async def test_postgres_ledger_resolves_password_provider_for_each_new_connection():
    captured = {}
    counter = 0

    def pool_factory(*args, **kwargs):
        captured.update(kwargs)
        return Pool(Connection())

    async def password_provider():
        nonlocal counter
        counter += 1
        return f"fresh-token-{counter}"

    PostgresLedger(
        "postgresql://adae_runtime@db.example.net:5432/adae?sslmode=verify-full",
        pool_factory=pool_factory,
        password_provider=password_provider,
    )
    resolve_kwargs = captured["kwargs"]
    first = await resolve_kwargs()
    second = await resolve_kwargs()
    assert first == {"prepare_threshold": None, "password": "fresh-token-1"}
    assert second == {"prepare_threshold": None, "password": "fresh-token-2"}


def test_postgres_ledger_rejects_static_password_when_dynamic_provider_is_used():
    with pytest.raises(ValueError, match="do not embed a static password"):
        PostgresLedger(
            "postgresql://user:static-secret@db.example.net:5432/adae",
            pool_factory=lambda *_args, **_kwargs: Pool(Connection()),
            password_provider=lambda: "dynamic-secret",
        )
    with pytest.raises(ValueError, match="do not embed a static password"):
        PostgresLedger(
            "postgresql://user@db.example.net:5432/adae?password=static-secret",
            pool_factory=lambda *_args, **_kwargs: Pool(Connection()),
            password_provider=lambda: "dynamic-secret",
        )


@pytest.mark.asyncio
async def test_runtime_schema_preflight_rejects_missing_v4_service_role_execute():
    ledger, _connection = ledger_for(Connection(v4_service_role_exec=False))
    with pytest.raises(LedgerRejected, match="ada_accept_action_v4"):
        await ledger.assert_runtime_schema_ready(require_tls=False)


@pytest.mark.asyncio
async def test_runtime_schema_preflight_rejects_legacy_v3_service_role_execute():
    ledger, _connection = ledger_for(Connection(legacy_v3_service_role_exec=True))
    with pytest.raises(LedgerRejected, match="legacy_v3_still_executable"):
        await ledger.assert_runtime_schema_ready(require_tls=False)
