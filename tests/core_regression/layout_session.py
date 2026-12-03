"""Session bootstrap: every PostgreSQL test runs on a fresh Supabase-layout DB.

If ``ADA_TEST_DATABASE_URL`` is set, a new database is created on that server
with pgcrypto in ``extensions`` (the production layout), the baseline snapshot
and every migration are applied, and ``ADA_TEST_DATABASE_URL`` is re-pointed
at it for the duration of the session. ``ADA_TEST_BASE_DATABASE_URL`` keeps the
original server DSN for tests that need to build additional databases.
"""
from __future__ import annotations

import os

_BASE = os.getenv("ADA_TEST_DATABASE_URL")
_CREATED: str | None = None

if _BASE and not os.getenv("ADA_TEST_BASE_DATABASE_URL"):
    try:
        import psycopg  # noqa: F401
    except ImportError:  # pragma: no cover
        pass
    else:
        from supabase_layout import create_layout_database

        _CREATED = create_layout_database(_BASE)
        os.environ["ADA_TEST_BASE_DATABASE_URL"] = _BASE
        os.environ["ADA_TEST_DATABASE_URL"] = _CREATED


def pytest_sessionfinish(session, exitstatus):  # pragma: no cover - cleanup only
    if _CREATED and _BASE and not os.getenv("ADA_KEEP_TEST_DATABASE"):
        import contextlib

        import psycopg
        from supabase_layout import drop_layout_database

        with contextlib.suppress(psycopg.Error):
            drop_layout_database(_BASE, _CREATED)
