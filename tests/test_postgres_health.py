from __future__ import annotations

import pytest
from psycopg import OperationalError

from ada_ledger.postgres import PostgresLedger


class Cursor:
    def __init__(self, value):
        self.value = value

    async def fetchone(self):
        return (self.value,)


class Connection:
    def __init__(self, *, value=1, error=None):
        self.value = value
        self.error = error
        self.statements = []

    async def execute(self, statement):
        self.statements.append(statement)
        if self.error:
            raise self.error
        return Cursor(self.value)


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
    return PostgresLedger("postgresql://unused", pool_factory=lambda *_args, **_kwargs: pool)


@pytest.mark.asyncio
async def test_health_check_pings_postgres_without_exposing_query_data():
    connection = Connection()
    ledger = ledger_for(connection)
    assert await ledger.health_check() is True
    assert connection.statements == ["SELECT 1"]


@pytest.mark.asyncio
async def test_health_check_returns_false_when_postgres_is_unavailable():
    ledger = ledger_for(Connection(error=OperationalError("private connection detail")))
    assert await ledger.health_check() is False
