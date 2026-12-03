#!/usr/bin/env python3
"""Credential-safe PostgreSQL logical backup/restore verification for disposable targets."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit, urlunsplit

import psycopg
from psycopg import sql


def _parse_conninfo(value: str) -> tuple[str, dict[str, str]]:
    parsed = urlsplit(value)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
        raise ValueError("database URL must be a PostgreSQL URI with a host")
    query = parse_qs(parsed.query, keep_blank_values=True)
    password = unquote(parsed.password or (query.get("password") or [""])[0])
    if not password:
        raise ValueError("database URL must provide a password for the isolated drill")
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port or 5432
    user = unquote(parsed.username or "")
    database = unquote(parsed.path.lstrip("/"))
    if not user or not database:
        raise ValueError("database URL must include a user and database name")
    safe_query = [(k, v) for k, vals in query.items() if k != "password" for v in vals]
    safe = urlunsplit((parsed.scheme, f"{quote(user, safe='')}@{host}:{port}", parsed.path, "&".join(
        f"{k}={v}" for k, v in safe_query
    ), ""))
    return safe, {"host": parsed.hostname, "port": str(port), "user": user,
                  "database": database, "password": password}


def _pgpass_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace(":", "\\:").replace("\n", "")


def _run(command: list[str], env: dict[str, str]) -> None:
    result = subprocess.run(command, env=env, text=True, capture_output=True, check=False)
    if result.returncode:
        # Do not echo command lines or server output: both can contain connection metadata.
        detail = (result.stderr or "").strip().splitlines()
        safe_detail = detail[-1][:500] if detail else "no utility diagnostics"
        raise RuntimeError(f"PostgreSQL utility failed ({Path(command[0]).name}, exit {result.returncode}): {safe_detail}")


def _inventory(conninfo: str) -> dict[str, object]:
    with psycopg.connect(conninfo) as conn:
        tables = conn.execute(
            """SELECT n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
               WHERE c.relkind IN ('r','p') AND n.nspname NOT IN ('pg_catalog','information_schema')
                 AND n.nspname NOT LIKE 'pg_toast%' ORDER BY n.nspname,c.relname"""
        ).fetchall()
        counts: dict[str, int] = {}
        for schema, table in tables:
            key = f"{schema}.{table}"
            counts[key] = conn.execute(
                sql.SQL("SELECT count(*) FROM {}.{}").format(sql.Identifier(schema), sql.Identifier(table))
            ).fetchone()[0]
        policies = conn.execute(
            "SELECT count(*) FROM pg_policies WHERE schemaname NOT IN ('pg_catalog','information_schema')"
        ).fetchone()[0]
        functions = conn.execute(
            """SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
               WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%'"""
        ).fetchone()[0]
        version = conn.execute("SELECT current_setting('server_version_num')::int").fetchone()[0]
    return {"postgres_version_num": version, "table_count": len(tables),
            "row_counts": counts, "rls_policy_count": policies, "function_count": functions}


def run(source_url: str, target_url: str, output: Path) -> dict[str, object]:
    source_safe, source = _parse_conninfo(source_url)
    target_safe, target = _parse_conninfo(target_url)
    if (source["host"], source["port"], source["database"]) == (target["host"], target["port"], target["database"]):
        raise ValueError("source and restore target must be different databases")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="adae-recovery-") as tmp:
        tmp_path = Path(tmp)
        passfile = tmp_path / "pgpass"
        lines = []
        for item in (source, target):
            lines.append(":".join(_pgpass_escape(item[k]) for k in
                                   ("host", "port", "database", "user", "password")))
        passfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
        passfile.chmod(0o600)
        env = dict(os.environ, PGPASSFILE=str(passfile), PGCONNECT_TIMEOUT="8")
        source_before = _inventory(source_safe)
        with psycopg.connect(target_safe) as conn:
            occupied = conn.execute(
                """SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                   WHERE c.relkind IN ('r','p') AND n.nspname NOT IN ('pg_catalog','information_schema')
                     AND n.nspname NOT LIKE 'pg_toast%'"""
            ).fetchone()[0]
        if occupied:
            raise ValueError("restore target is not empty; refusing to overwrite it")
        dump = tmp_path / "adae.dump"
        started = time.monotonic()
        _run([*shlex.split(os.getenv("PG_DUMP_BIN", "pg_dump")), "--format=custom", "--no-owner", "--no-acl", "--dbname", source_safe,
              "--file", str(dump)], env)
        backup_seconds = time.monotonic() - started
        digest = hashlib.sha256(dump.read_bytes()).hexdigest()
        restore_started = time.monotonic()
        _run([*shlex.split(os.getenv("PG_RESTORE_BIN", "pg_restore")), "--exit-on-error", "--no-owner", "--no-acl", "--dbname", target_safe,
              str(dump)], env)
        restore_seconds = time.monotonic() - restore_started
        target_after = _inventory(target_safe)
        if source_before != target_after:
            raise RuntimeError("restored database inventory differs from source")
        report = {
            "evidence_version": "1.0", "drill": "postgres-logical-backup-restore",
            "source_database": source["database"], "restore_target_database": target["database"],
            "source_and_target_distinct": True, "target_was_empty": True,
            "backup_sha256": digest, "backup_bytes": dump.stat().st_size,
            "backup_seconds": round(backup_seconds, 4), "restore_seconds": round(restore_seconds, 4),
            "source_inventory": source_before, "restored_inventory": target_after,
            "inventory_match": True, "result": "passed",
            "limitations": ["single-node logical backup/restore only", "not PITR or WAL replay",
                            "not a multi-region failover test", "backup stored temporarily and removed after verification"]
        }
        output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-url", required=True)
    parser.add_argument("--target-url", required=True, help="Must identify a different, empty disposable database")
    parser.add_argument("--json-out", type=Path, default=Path("build/recovery/postgres-restore-drill.json"))
    args = parser.parse_args()
    report = run(args.source_url, args.target_url, args.json_out)
    print(json.dumps({k: report[k] for k in ("result", "backup_sha256", "backup_bytes", "backup_seconds",
                                               "restore_seconds", "source_inventory", "inventory_match")}, indent=2))
    print(f"Evidence: {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
