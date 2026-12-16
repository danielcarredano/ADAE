"""Run a credential-free, disposable PostgreSQL physical-backup/PITR lab with Docker."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import psycopg
from postgres_pitr_archive import archive_bundle, download_bundle
from postgres_pitr_bundle import (
    create_bundle,
    generate_key_material,
    restore_bundle,
    wal_order,
)

from ada_ledger.object_storage import SupabaseObjectStore

IMAGE = "postgres:17.12"
ACTIVE_CONTAINERS: list[str] = []
ACTIVE_WORKSPACES: list[Path] = []
SEGMENT_NAME = re.compile(r"\(file ([0-9A-F]{24})\)")


def _run(command: list[str], *, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, text=True, capture_output=True, check=False, timeout=timeout)
    if check and result.returncode:
        diagnostic = (result.stderr or result.stdout or "no diagnostic").strip().splitlines()
        raise RuntimeError(f"command failed ({Path(command[0]).name}, exit {result.returncode}): {diagnostic[-1][:500]}")
    return result


def _port(container: str) -> int:
    value = _run(["docker", "port", container, "5432/tcp"]).stdout.strip().splitlines()[0]
    return int(value.rsplit(":", 1)[1])


def _connect(port: int, user: str, password: str, timeout_seconds: float = 60) -> psycopg.Connection:
    deadline = time.monotonic() + timeout_seconds
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return psycopg.connect(
                host="127.0.0.1", port=port, dbname="postgres", user=user, password=password,
                connect_timeout=2,
            )
        except psycopg.OperationalError as exc:
            last_error = exc
            time.sleep(0.5)
    raise RuntimeError(f"PostgreSQL did not become ready on port {port}: {last_error}")


def _wal_range(first: str, last: str, segment_size: int) -> list[str]:
    first_timeline, first_order = wal_order(first, segment_size)
    last_timeline, last_order = wal_order(last, segment_size)
    if first_timeline != last_timeline or last_order < first_order:
        raise ValueError("backup and PITR endpoint WAL segments are not on one increasing timeline")
    per_log = 2**32 // segment_size
    result = []
    for order in range(first_order, last_order + 1):
        log_id, segment_id = divmod(order, per_log)
        result.append(f"{first_timeline:08X}{log_id:08X}{segment_id:08X}")
    return result


def _wait_for_segments(archive: Path, required: list[str], timeout: float = 90) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all((archive / name).is_file() for name in required):
            return
        time.sleep(0.25)
    missing = [name for name in required if not (archive / name).is_file()]
    raise RuntimeError(f"WAL archiver did not publish all required segments: {missing}")


def run_drill(
    output: Path,
    *,
    archive_supabase: bool = False,
    tenant_id: str = "pitr-drill",
    backup_id: str | None = None,
) -> dict[str, object]:
    if shutil.which("docker") is None:
        raise RuntimeError("Docker is required for the disposable PITR lab")
    run_id = uuid.uuid4().hex[:10]
    source_container = f"adae-pitr-source-{run_id}"
    restore_container = f"adae-pitr-restore-{run_id}"
    password = uuid.uuid4().hex + "aA1!"
    user = "adae_drill"
    started_at = datetime.now(UTC)
    root = Path(tempfile.mkdtemp(prefix="adae-pitr-", dir="/dev/shm"))
    ACTIVE_WORKSPACES.append(root)
    source_data = root / "source-data"
    archive = root / "wal-archive"
    backup = root / "basebackup"
    bundle = root / "encrypted-bundle"
    keys_dir = root / "key-material"
    restored_data = root / "restored-data"
    decrypted_wal = root / "decrypted-wal"
    downloaded_bundle = root / "downloaded-bundle"
    for path in (source_data, archive, backup):
        path.mkdir(mode=0o700)
    _run([
        "docker", "run", "-d", "--name", source_container, "-p", "127.0.0.1::5432",
        "-e", f"POSTGRES_USER={user}", "-e", f"POSTGRES_PASSWORD={password}",
        "-v", f"{root}:/drill", "-v", f"{source_data}:/var/lib/postgresql/data", "-v", f"{archive}:/wal_archive",
        "--entrypoint", "/bin/sh", IMAGE, "-ec",
        'chown postgres:postgres /wal_archive && chmod 0755 /wal_archive && exec docker-entrypoint.sh postgres "$@"',
        "--", "-c", "wal_level=replica", "-c", "archive_mode=on", "-c", "archive_timeout=1s",
        "-c", "archive_command=test ! -f /wal_archive/%f && cp %p /wal_archive/%f && chmod 0644 /wal_archive/%f",
    ])
    ACTIVE_CONTAINERS.append(source_container)
    source_port = _port(source_container)
    with _connect(source_port, user, password) as conn:
        conn.execute("CREATE TABLE pitr_probe (event text PRIMARY KEY)")
        conn.execute("INSERT INTO pitr_probe(event) VALUES ('before_basebackup')")
        conn.commit()
        version = conn.execute("SHOW server_version").fetchone()[0]
        system_id = str(conn.execute("SELECT system_identifier FROM pg_control_system()").fetchone()[0])
        segment_size = int(conn.execute("SELECT pg_size_bytes(current_setting('wal_segment_size'))").fetchone()[0])
    _run([
        "docker", "exec", "-u", f"{os.getuid()}:{os.getgid()}",
        source_container, "sh", "-ec", 'export PGPASSWORD="$POSTGRES_PASSWORD"; exec "$@"', "--",
        "pg_basebackup", "-h", "127.0.0.1", "-p", "5432", "-U", user,
        "-D", "/drill/basebackup", "-Fp", "-X", "stream", "-c", "fast",
    ])
    # No credential is persisted beyond this disposable run.
    backup_label = backup / "backup_label"
    if not backup_label.exists():
        raise RuntimeError("pg_basebackup completed without a backup_label")
    label = backup_label.read_text(encoding="utf-8", errors="replace")
    match = SEGMENT_NAME.search(next((line for line in label.splitlines() if line.startswith("START WAL LOCATION:")), ""))
    if not match:
        raise RuntimeError("could not extract the physical backup start WAL segment")
    start_wal = match.group(1)
    with _connect(source_port, user, password) as conn:
        conn.execute("INSERT INTO pitr_probe(event) VALUES ('after_basebackup_one')")
        conn.commit()
        target_time = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        conn.commit()
        time.sleep(2.0)
        conn.execute("INSERT INTO pitr_probe(event) VALUES ('after_basebackup_two')")
        conn.commit()
        second_commit_observed = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        end_wal, end_lsn = conn.execute(
            "SELECT pg_walfile_name(pg_current_wal_lsn()), pg_current_wal_lsn()::text"
        ).fetchone()
        conn.execute("SELECT pg_switch_wal()")
        conn.commit()
    required_wal = _wal_range(start_wal, end_wal, segment_size)
    _wait_for_segments(archive, required_wal)
    backup_stop_lsn = ""
    with _connect(source_port, user, password) as conn:
        backup_stop_lsn = str(conn.execute("SELECT pg_current_wal_lsn()::text").fetchone()[0])
    key_paths = generate_key_material(keys_dir)
    metadata = {
        "postgres_version": version,
        "system_identifier": system_id,
        "timeline": int(start_wal[:8], 16),
        "backup_start_wal": start_wal,
        "pitr_end_wal": end_wal,
        "start_lsn": next(line.split(":", 1)[1].strip().split(" ")[0] for line in label.splitlines() if line.startswith("START WAL LOCATION:")),
        "pitr_end_lsn": end_lsn,
        "backup_stop_observed_lsn": backup_stop_lsn,
        "wal_segment_size": segment_size,
        "required_wal_segments": required_wal,
        "recovery_target_time": target_time.isoformat(),
        "scenario": "recover to after_basebackup_one; after_basebackup_two must be absent",
    }
    manifest = create_bundle(
        backup, archive, bundle, Path(key_paths["encryption_key"]),
        Path(key_paths["signing_private_key"]), Path(key_paths["trusted_public_key"]), metadata,
    )
    restore_source = bundle
    archive_evidence: dict[str, object] | None = None
    download_evidence: dict[str, object] | None = None
    if archive_supabase:
        active_backup_id = backup_id or f"pitr-{started_at:%Y%m%dT%H%M%SZ}-{run_id}"
        store = SupabaseObjectStore.from_env()
        try:
            archive_evidence = archive_bundle(
                bundle,
                store,
                tenant_id=tenant_id,
                backup_id=active_backup_id,
                encryption_key_path=Path(key_paths["encryption_key"]),
                trusted_public_key_path=Path(key_paths["trusted_public_key"]),
                signing_private_key_path=Path(key_paths["signing_private_key"]),
            )
            download_evidence = download_bundle(
                store,
                tenant_id=tenant_id,
                backup_id=active_backup_id,
                destination=downloaded_bundle,
                encryption_key_path=Path(key_paths["encryption_key"]),
                trusted_public_key_path=Path(key_paths["trusted_public_key"]),
            )
            restore_source = downloaded_bundle
        finally:
            store.close()

    restore_started = time.monotonic()
    restore_bundle(
        restore_source, Path(key_paths["encryption_key"]), Path(key_paths["trusted_public_key"]),
        restored_data, decrypted_wal,
    )
    # The image entrypoint takes ownership of PGDATA, but not of the separate
    # WAL mount. Hand the private WAL files to the image's PostgreSQL user
    # before mounting them read-only, without granting access to other users.
    decrypted_wal.chmod(0o700)
    _run([
        "docker", "run", "--rm", "--network", "none",
        "-v", f"{decrypted_wal}:/wal_archive",
        "--entrypoint", "chown", IMAGE, "-R", "postgres:postgres", "/wal_archive",
    ])
    (restored_data / "recovery.signal").touch(mode=0o600)
    _run([
        "docker", "run", "-d", "--name", restore_container, "-p", "127.0.0.1::5432",
        "-v", f"{restored_data}:/var/lib/postgresql/data", "-v", f"{decrypted_wal}:/wal_archive:ro",
        IMAGE,
        "-c", "restore_command=cp /wal_archive/%f %p",
        "-c", f"recovery_target_time={target_time.isoformat()}",
        "-c", "recovery_target_inclusive=on", "-c", "recovery_target_action=promote",
    ])
    ACTIVE_CONTAINERS.append(restore_container)
    recovered_port = _port(restore_container)
    with _connect(recovered_port, user, password, timeout_seconds=120) as conn:
        events = [row[0] for row in conn.execute("SELECT event FROM pitr_probe ORDER BY event").fetchall()]
        in_recovery = bool(conn.execute("SELECT pg_is_in_recovery()").fetchone()[0])
    recovery_seconds = round(time.monotonic() - restore_started, 4)
    expected = ["after_basebackup_one", "before_basebackup"]
    if set(events) != set(expected) or in_recovery:
        logs = _run(["docker", "logs", "--tail", "80", restore_container], check=False).stderr
        raise RuntimeError(f"PITR result mismatch; events={events}, still_in_recovery={in_recovery}; logs={logs[-5000:]}")
    encrypted_bytes = sum(path.stat().st_size for path in (bundle / "artifacts").rglob("*.aead"))
    result = {
        "evidence_version": "1.0",
        "drill": "postgres-physical-backup-encrypted-wal-pitr",
        "result": "passed",
        "executed_at": started_at.isoformat(),
        "postgres_image": IMAGE,
        "postgres_version": version,
        "system_identifier": system_id,
        "timeline": metadata["timeline"],
        "backup_start_wal": start_wal,
        "pitr_end_wal": end_wal,
        "wal_segment_size": segment_size,
        "required_wal_segment_count": len(required_wal),
        "encrypted_artifact_count": len(manifest["artifacts"]),
        "encrypted_artifact_bytes": encrypted_bytes,
        "manifest_sha256": hashlib.sha256((bundle / "manifest.json").read_bytes().rstrip(b"\n")).hexdigest(),
        "recovery_target_time": target_time.isoformat(),
        "recovered_events": events,
        "expected_recovered_events": expected,
        "excluded_post_target_event": "after_basebackup_two",
        "recovery_promoted": not in_recovery,
        "restore_source": "supabase_object_archive_readback" if archive_supabase else "local_encrypted_bundle",
        "supabase_archive": archive_evidence,
        "supabase_download_verification": download_evidence,
        "measured_restore_seconds": recovery_seconds,
        "intentional_recovery_gap_seconds": round((second_commit_observed - target_time).total_seconds(), 4),
        "plaintext_staging": "temporary /dev/shm workspace, removed at drill exit",
        "limitations": [
            "single disposable PostgreSQL 17.12 container and one timeline",
            "ephemeral local AES-256 key; no external KMS or durable key custody",
            "WAL and physical backup exist only in temporary memory-backed storage",
            "no object-lock, retention, multi-region replication, or independent restore host",
            "measured restore duration is a lab observation, not a production RTO",
            "the trust anchor is supplied out of band for this run; production trust distribution is not implemented",
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json-out", type=Path, default=Path("docs/benchmark-evidence/2026-12-01/postgres-pitr-drill-v1.json"))
    parser.add_argument("--archive-supabase", action="store_true", help="upload the signed encrypted bundle, fetch it back, and restore from the downloaded copy")
    parser.add_argument("--tenant-id", default="pitr-drill", help="tenant namespace for the archive catalog")
    parser.add_argument("--backup-id", help="stable archive identity; default is unique to this drill run")
    args = parser.parse_args()
    try:
        result = run_drill(
            args.json_out,
            archive_supabase=args.archive_supabase,
            tenant_id=args.tenant_id,
            backup_id=args.backup_id,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    finally:
        # Remove even failed disposable containers; this never touches external cloud resources.
        for container_name in ACTIVE_CONTAINERS:
            _run(["docker", "rm", "-f", container_name], check=False)
        ACTIVE_CONTAINERS.clear()
        host_identity = f"{os.getuid()}:{os.getgid()}"
        for workspace in ACTIVE_WORKSPACES:
            if workspace.exists():
                # PostgreSQL containers create 0600/0700 files owned by UID 999.
                # Reassign the private tmpfs workspace through a short-lived root
                # helper container before the non-root CI runner removes it.
                _run([
                    "docker", "run", "--rm", "-v", f"{workspace}:/drill",
                    "--entrypoint", "sh", IMAGE, "-c", f"chown -R {host_identity} /drill",
                ], timeout=120)
                shutil.rmtree(workspace)
        ACTIVE_WORKSPACES.clear()


if __name__ == "__main__":
    raise SystemExit(main())
