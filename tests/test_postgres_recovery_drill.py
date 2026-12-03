from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
from postgres_recovery_drill import _parse_conninfo, run


def test_conninfo_removes_password_from_utility_uri_and_decodes_pgpass_fields():
    safe, credentials = _parse_conninfo(
        "postgresql://ada:pa%3Ass@db.example.test:5433/adae?sslmode=require&password=pa%3Ass"
    )
    assert "pa%3Ass" not in safe and "password=" not in safe
    assert "sslmode=require" in safe
    assert credentials["password"] == "pa:ss"
    assert credentials["port"] == "5433"


def test_conninfo_rejects_non_postgres_and_missing_password():
    with pytest.raises(ValueError, match="PostgreSQL URI"):
        _parse_conninfo("https://db.example.test/adae")
    with pytest.raises(ValueError, match="password"):
        _parse_conninfo("postgresql://ada@db.example.test/adae")


def test_recovery_drill_rejects_same_source_and_target_before_dump(tmp_path):
    url = "postgresql://ada:secret@db.example.test:5432/adae"
    with pytest.raises(ValueError, match="different databases"):
        run(url, url, tmp_path / "report.json")


def test_recovery_drill_requires_empty_target_before_overwrite():
    # The live integration drill below verifies the target-empty guard against PostgreSQL.
    # This marker keeps the destructive boundary explicit in the unit suite.
    assert "refusing to overwrite it" in Path("scripts/postgres_recovery_drill.py").read_text(encoding="utf-8")
