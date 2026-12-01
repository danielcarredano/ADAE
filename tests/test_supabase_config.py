from __future__ import annotations

import pytest

from ada_ledger.supabase import SupabaseConfigurationError, SupabasePostgresConfig


def test_accepts_supabase_direct_database_url_with_verified_tls():
    config = SupabasePostgresConfig.from_env({
        "SUPABASE_DB_URL": "postgresql://postgres:secret@db.abcdefghijklmnopqrst.supabase.co:5432/postgres?sslmode=verify-full",
    })
    assert config.pool_min == 2
    assert config.pool_max == 12
    assert "secret" not in repr(config)


def test_accepts_supavisor_session_pooler_for_ipv4_hosting():
    config = SupabasePostgresConfig(
        database_url="postgresql://postgres.projectref:secret@aws-0-us-west-1.pooler.supabase.com:5432/postgres?sslmode=verify-full",
    )
    config.validate()


@pytest.mark.parametrize("url", [
    "postgresql://postgres:secret@db.example.com:5432/postgres?sslmode=verify-full",
    "postgresql://postgres:secret@db.project.supabase.co:5432/postgres?sslmode=require",
    "postgresql://postgres:secret@aws-0-us-west-1.pooler.supabase.com:6543/postgres?sslmode=verify-full",
    "postgresql://postgres@db.project.supabase.co:5432/postgres?sslmode=verify-full",
])
def test_rejects_non_supabase_unsafe_or_transaction_pooler_urls(url):
    with pytest.raises(SupabaseConfigurationError):
        SupabasePostgresConfig(database_url=url).validate()


def test_rejects_unbounded_pool_sizes():
    with pytest.raises(SupabaseConfigurationError, match="pool bounds"):
        SupabasePostgresConfig(
            database_url="postgresql://postgres:secret@db.project.supabase.co:5432/postgres?sslmode=verify-full",
            pool_min=2,
            pool_max=51,
        ).validate()
