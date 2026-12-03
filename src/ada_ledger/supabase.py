from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit


class SupabaseConfigurationError(ValueError):
    """Invalid Supabase PostgreSQL connection configuration."""


@dataclass(frozen=True, slots=True)
class SupabasePostgresConfig:
    """Validated Supabase Postgres settings for ADAE's persistent Python host.

    Use the direct endpoint or Supavisor session mode (port 5432). The
    transaction pooler is deliberately rejected because ADAE's persistent
    psycopg pool should use session semantics.
    """

    database_url: str = field(repr=False)
    pool_min: int = 2
    pool_max: int = 12

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> SupabasePostgresConfig:
        env = os.environ if environ is None else environ
        url = env.get("SUPABASE_DB_URL") or env.get("ADAE_DATABASE_URL")
        if not url:
            raise SupabaseConfigurationError("SUPABASE_DB_URL is required")
        try:
            pool_min = int(env.get("ADAE_DB_POOL_MIN", "2"))
            pool_max = int(env.get("ADAE_DB_POOL_MAX", "12"))
        except ValueError as exc:
            raise SupabaseConfigurationError("ADAE database pool bounds must be integers") from exc
        config = cls(database_url=url, pool_min=pool_min, pool_max=pool_max)
        config.validate()
        return config

    def validate(self) -> None:
        parsed = urlsplit(self.database_url)
        if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname or not parsed.username:
            raise SupabaseConfigurationError("Supabase database URL must be an absolute PostgreSQL URL with a username")
        host = parsed.hostname.lower()
        is_direct = host.endswith(".supabase.co") and host.startswith("db.")
        is_shared_pooler = host.endswith(".pooler.supabase.com")
        if not (is_direct or is_shared_pooler):
            raise SupabaseConfigurationError("database host must be a Supabase direct endpoint or Supavisor pooler")
        try:
            port = parsed.port or 5432
        except ValueError as exc:
            raise SupabaseConfigurationError("Supabase database URL has an invalid port") from exc
        if port != 5432:
            raise SupabaseConfigurationError("ADAE persistent host requires Supabase direct or session-pooler port 5432; transaction pooler port 6543 is not supported")
        query = parse_qs(parsed.query)
        if query.get("sslmode") != ["verify-full"]:
            raise SupabaseConfigurationError("Supabase database URL must set sslmode=verify-full")
        if not 1 <= self.pool_min <= self.pool_max <= 50:
            raise SupabaseConfigurationError("database pool bounds must satisfy 1 <= min <= max <= 50")
        if parsed.password is None or not parsed.password:
            raise SupabaseConfigurationError("Supabase database password must be supplied through the deployment secret, not source code")
        if parsed.fragment:
            raise SupabaseConfigurationError("Supabase database URL must not contain a fragment")
