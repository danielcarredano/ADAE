"""Create and verify signed, encrypted PostgreSQL physical-backup/WAL bundles."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import struct
import tarfile
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"ADAE-PITR-AEAD-1\n"
CHUNK_BYTES = 1024 * 1024
_LENGTH = struct.Struct(">I")
_WAL_NAME = re.compile(r"^[0-9A-F]{24}$")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def generate_key_material(directory: Path) -> dict[str, str]:
    """Create disposable local drill keys; keep this directory outside the bundle."""
    directory.mkdir(parents=True, exist_ok=True)
    encryption_key = AESGCM.generate_key(bit_length=256)
    signing_key = Ed25519PrivateKey.generate()
    private_bytes = signing_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    public_bytes = signing_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    _write_private(directory / "encryption.key", encryption_key)
    _write_private(directory / "signing-private.key", private_bytes)
    _write_private(directory / "signing-public.key", public_bytes)
    return {
        "encryption_key": str(directory / "encryption.key"),
        "signing_private_key": str(directory / "signing-private.key"),
        "trusted_public_key": str(directory / "signing-public.key"),
    }


def _load_encryption_key(path: Path) -> bytes:
    key = path.read_bytes()
    if len(key) != 32:
        raise ValueError("AES-256 key file must contain exactly 32 raw bytes")
    return key


def _load_private_key(path: Path) -> Ed25519PrivateKey:
    raw = path.read_bytes()
    if len(raw) != 32:
        raise ValueError("Ed25519 private key file must contain exactly 32 raw bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def _load_public_key(path: Path) -> tuple[Ed25519PublicKey, bytes]:
    raw = path.read_bytes()
    if len(raw) != 32:
        raise ValueError("trusted Ed25519 public key file must contain exactly 32 raw bytes")
    return Ed25519PublicKey.from_public_bytes(raw), raw


def wal_order(filename: str, wal_segment_size: int) -> tuple[int, int]:
    if not _WAL_NAME.fullmatch(filename):
        raise ValueError(f"invalid WAL segment filename: {filename!r}")
    if wal_segment_size <= 0 or (2**32) % wal_segment_size:
        raise ValueError("WAL segment size must evenly divide 2^32")
    timeline = int(filename[:8], 16)
    log_id = int(filename[8:16], 16)
    segment_id = int(filename[16:], 16)
    per_log = 2**32 // wal_segment_size
    if segment_id >= per_log:
        raise ValueError(f"WAL segment number is out of range: {filename}")
    return timeline, log_id * per_log + segment_id


def validate_wal_range(names: list[str], wal_segment_size: int) -> list[str]:
    if not names:
        raise ValueError("WAL inventory is empty")
    if len(set(names)) != len(names):
        raise ValueError("WAL inventory contains duplicate segments")
    indexed = sorted((wal_order(name, wal_segment_size), name) for name in names)
    timelines = {item[0][0] for item in indexed}
    if len(timelines) != 1:
        raise ValueError("a single PITR bundle must not mix WAL timelines")
    orders = [item[0][1] for item in indexed]
    if orders != list(range(orders[0], orders[-1] + 1)):
        raise ValueError("WAL inventory contains a missing or reordered segment")
    return [item[1] for item in indexed]


def _encrypt_file(source: Path, destination: Path, key: bytes, logical_name: str) -> dict[str, Any]:
    aes = AESGCM(key)
    plain_hash = hashlib.sha256()
    plain_bytes = 0
    chunks = 0
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_name(destination.name + ".partial")
    with source.open("rb") as src, tmp.open("xb") as out:
        out.write(MAGIC)
        while chunk := src.read(CHUNK_BYTES):
            nonce = secrets.token_bytes(12)
            aad = f"{logical_name}:{chunks}".encode()
            encrypted = aes.encrypt(nonce, chunk, aad)
            out.write(_LENGTH.pack(len(encrypted)))
            out.write(nonce)
            out.write(encrypted)
            plain_hash.update(chunk)
            plain_bytes += len(chunk)
            chunks += 1
        out.write(_LENGTH.pack(0))
    tmp.replace(destination)
    return {
        "name": logical_name,
        "ciphertext_file": destination.name,
        "ciphertext_bytes": destination.stat().st_size,
        "ciphertext_sha256": _sha256(destination),
        "plaintext_bytes": plain_bytes,
        "plaintext_sha256": plain_hash.hexdigest(),
        "chunk_count": chunks,
        "algorithm": "AES-256-GCM",
        "chunk_bytes": CHUNK_BYTES,
    }


def _decrypt_file(source: Path, destination: Path, key: bytes, logical_name: str) -> dict[str, Any]:
    aes = AESGCM(key)
    plain_hash = hashlib.sha256()
    plain_bytes = 0
    chunks = 0
    tmp = destination.with_name(destination.name + ".partial")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    try:
        with source.open("rb") as inp, tmp.open("xb") as out:
            if inp.read(len(MAGIC)) != MAGIC:
                raise ValueError("encrypted artifact has an unknown format")
            while True:
                raw_length = inp.read(_LENGTH.size)
                if len(raw_length) != _LENGTH.size:
                    raise ValueError("encrypted artifact is truncated before its end marker")
                length = _LENGTH.unpack(raw_length)[0]
                if length == 0:
                    if inp.read(1):
                        raise ValueError("encrypted artifact contains trailing bytes")
                    break
                if length > CHUNK_BYTES + 16:
                    raise ValueError("encrypted artifact chunk exceeds the format limit")
                nonce = inp.read(12)
                encrypted = inp.read(length)
                if len(nonce) != 12 or len(encrypted) != length:
                    raise ValueError("encrypted artifact contains a truncated chunk")
                chunk = aes.decrypt(nonce, encrypted, f"{logical_name}:{chunks}".encode())
                out.write(chunk)
                plain_hash.update(chunk)
                plain_bytes += len(chunk)
                chunks += 1
        tmp.replace(destination)
    except InvalidTag as exc:
        tmp.unlink(missing_ok=True)
        raise ValueError("encrypted artifact authentication failed") from exc
    except (OSError, ValueError):
        tmp.unlink(missing_ok=True)
        raise
    return {"plaintext_bytes": plain_bytes, "plaintext_sha256": plain_hash.hexdigest(), "chunk_count": chunks}


def _safe_relative_name(value: str) -> str:
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "\\" in value or not path.parts:
        raise ValueError("bundle contains an unsafe artifact path")
    if str(path) != value:
        raise ValueError("bundle artifact paths must be normalized")
    return value


def _safe_extract(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts or member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                raise ValueError("base backup archive contains an unsafe member")
            target = (destination / Path(*name.parts)).resolve()
            if target != root and root not in target.parents:
                raise ValueError("base backup archive escapes the restore directory")
        # Python 3.11.2 lacks extraction filters. Copy only validated regular
        # file contents, never archive ownership, mode bits or link metadata.
        # The restore contract requires an empty, private destination.
        for member in tar.getmembers():
            target = destination / member.name
            if member.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            source = tar.extractfile(member)
            if source is None:
                raise ValueError("missing base backup file contents")
            with source, target.open("xb") as output:
                target.chmod(0o600)
                shutil.copyfileobj(source, output)


def create_bundle(
    basebackup_dir: Path,
    wal_dir: Path,
    bundle_dir: Path,
    encryption_key_path: Path,
    signing_private_key_path: Path,
    trusted_public_key_path: Path,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    required = metadata.get("required_wal_segments")
    segment_size = int(metadata.get("wal_segment_size", 0))
    if not isinstance(required, list) or not required:
        raise ValueError("metadata must include the required_wal_segments list")
    ordered_wal = validate_wal_range([str(item) for item in required], segment_size)
    if bundle_dir.exists() and any(bundle_dir.iterdir()):
        raise ValueError("bundle output directory must be empty")
    if not basebackup_dir.is_dir() or not any(basebackup_dir.iterdir()):
        raise ValueError("base backup directory is missing or empty")
    for name in ordered_wal:
        if not (wal_dir / name).is_file():
            raise ValueError(f"required WAL segment is missing: {name}")
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir()
    key = _load_encryption_key(encryption_key_path)
    private_key = _load_private_key(signing_private_key_path)
    _, public_bytes = _load_public_key(trusted_public_key_path)
    derived_public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    if not secrets.compare_digest(derived_public, public_bytes):
        raise ValueError("signing private key does not match the trusted public key")
    temp_tar = bundle_dir / ".basebackup.tar.gz.partial"
    records: list[dict[str, Any]] = []
    try:
        with tarfile.open(temp_tar, "w:gz") as tar:
            for child in sorted(basebackup_dir.iterdir()):
                tar.add(child, arcname=child.name, recursive=True)
        record = _encrypt_file(temp_tar, artifacts_dir / "basebackup.tar.gz.aead", key, "basebackup.tar.gz")
        record["ciphertext_file"] = "basebackup.tar.gz.aead"
        records.append(record)
        wal_artifacts = artifacts_dir / "wal"
        wal_artifacts.mkdir()
        wal_records = []
        for name in ordered_wal:
            record = _encrypt_file(wal_dir / name, wal_artifacts / f"{name}.aead", key, f"wal/{name}")
            record["ciphertext_file"] = f"wal/{name}.aead"
            wal_records.append(record)
        records.extend(wal_records)
        created_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        safe_metadata = dict(metadata)
        safe_metadata["required_wal_segments"] = ordered_wal
        manifest = {
            "format": "adae-postgres-pitr-bundle-v1",
            "created_at": created_at,
            "encryption": "AES-256-GCM-chunked-v1",
            "signature": "Ed25519",
            "signing_public_key_sha256": hashlib.sha256(public_bytes).hexdigest(),
            "metadata": safe_metadata,
            "artifacts": records,
        }
        raw_manifest = _canonical(manifest)
        signature = private_key.sign(raw_manifest)
        (bundle_dir / "manifest.json").write_bytes(raw_manifest + b"\n")
        (bundle_dir / "manifest.sig").write_text(base64.b64encode(signature).decode("ascii") + "\n", encoding="ascii")
        return manifest
    finally:
        temp_tar.unlink(missing_ok=True)


def verify_bundle(
    bundle_dir: Path,
    encryption_key_path: Path,
    trusted_public_key_path: Path,
    *,
    trusted_key_not_after: datetime | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    manifest_path = bundle_dir / "manifest.json"
    signature_path = bundle_dir / "manifest.sig"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        raw_manifest = _canonical(manifest)
        signature = base64.b64decode(signature_path.read_text(encoding="ascii").strip(), validate=True)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError("bundle manifest or signature is unreadable") from exc
    if manifest.get("format") != "adae-postgres-pitr-bundle-v1":
        raise ValueError("unsupported PITR bundle format")
    if manifest.get("encryption") != "AES-256-GCM-chunked-v1" or manifest.get("signature") != "Ed25519":
        raise ValueError("bundle cryptographic algorithms are not supported")
    created_at = datetime.fromisoformat(str(manifest.get("created_at", "")))
    checked_at = now or datetime.now(UTC)
    if created_at.tzinfo is None or checked_at.tzinfo is None:
        raise ValueError("manifest and verifier timestamps must be timezone-aware")
    if created_at > checked_at.replace(microsecond=0) + timedelta(minutes=5):
        raise ValueError("manifest creation time is in the future")
    if trusted_key_not_after is not None and checked_at >= trusted_key_not_after:
        raise ValueError("trusted signing key is expired under the verifier's trust policy")
    public_key, public_bytes = _load_public_key(trusted_public_key_path)
    fingerprint = hashlib.sha256(public_bytes).hexdigest()
    if not secrets.compare_digest(fingerprint, str(manifest.get("signing_public_key_sha256", ""))):
        raise ValueError("trusted public key fingerprint does not match the signed manifest")
    try:
        public_key.verify(signature, raw_manifest)
    except InvalidSignature as exc:
        raise ValueError("manifest signature verification failed") from exc
    _load_encryption_key(encryption_key_path)
    records = manifest.get("artifacts")
    if not isinstance(records, list) or not records:
        raise ValueError("manifest has no artifact inventory")
    names: set[str] = set()
    logical_names: set[str] = set()
    for item in records:
        relative = _safe_relative_name(str(item.get("ciphertext_file", "")))
        logical = str(item.get("name", ""))
        if not logical or relative in names or logical in logical_names:
            raise ValueError("manifest contains an empty name or duplicate artifact path")
        if logical == "basebackup.tar.gz":
            expected_path = "basebackup.tar.gz.aead"
        elif logical.startswith("wal/") and _WAL_NAME.fullmatch(logical[4:]):
            expected_path = f"{logical}.aead"
        else:
            raise ValueError("manifest contains an unsupported logical artifact name")
        if relative != expected_path:
            raise ValueError("manifest logical name does not match its encrypted artifact path")
        names.add(relative)
        logical_names.add(logical)
        path = bundle_dir / "artifacts" / relative
        if not path.is_file():
            raise ValueError(f"manifest artifact is missing: {relative}")
        if path.stat().st_size != int(item.get("ciphertext_bytes", -1)) or _sha256(path) != item.get("ciphertext_sha256"):
            raise ValueError(f"encrypted artifact hash/size mismatch: {relative}")
    disk_names = {path.relative_to(bundle_dir / "artifacts").as_posix() for path in (bundle_dir / "artifacts").rglob("*") if path.is_file()}
    if disk_names != names:
        raise ValueError("bundle artifact directory contains unmanifested or missing files")
    if "basebackup.tar.gz" not in logical_names:
        raise ValueError("manifest must contain exactly one base backup artifact")
    metadata = manifest.get("metadata", {})
    if not isinstance(metadata, dict):
        raise TypeError("manifest metadata must be an object")
    required = metadata.get("required_wal_segments", [])
    if not isinstance(required, list) or not required:
        raise ValueError("manifest must list required WAL segments")
    segment_size = int(metadata.get("wal_segment_size", 0))
    ordered = validate_wal_range([str(item) for item in required], segment_size)
    if required != ordered:
        raise ValueError("manifest WAL sequence is not in canonical segment order")
    if "timeline" in metadata and int(metadata["timeline"]) != int(ordered[0][:8], 16):
        raise ValueError("manifest timeline does not match its WAL inventory")
    if metadata.get("backup_start_wal", ordered[0]) != ordered[0] or metadata.get("pitr_end_wal", ordered[-1]) != ordered[-1]:
        raise ValueError("manifest WAL endpoints do not match the required segment range")
    present_wal = {str(item.get("name", "")) for item in records if str(item.get("name", "")).startswith("wal/")}
    if present_wal != {f"wal/{name}" for name in ordered}:
        raise ValueError("encrypted WAL inventory does not match required WAL segments")
    return {
        "result": "verified",
        "artifact_count": len(records),
        "wal_segment_count": len(ordered),
        "created_at": created_at.isoformat(),
        "manifest_sha256": hashlib.sha256(raw_manifest).hexdigest(),
        "signing_key_fingerprint": fingerprint,
    }


def restore_bundle(
    bundle_dir: Path,
    encryption_key_path: Path,
    trusted_public_key_path: Path,
    data_dir: Path,
    wal_dir: Path,
    *,
    trusted_key_not_after: datetime | None = None,
) -> dict[str, Any]:
    verification = verify_bundle(
        bundle_dir, encryption_key_path, trusted_public_key_path, trusted_key_not_after=trusted_key_not_after
    )
    data_resolved = data_dir.resolve()
    wal_resolved = wal_dir.resolve()
    if data_resolved == wal_resolved or data_resolved in wal_resolved.parents or wal_resolved in data_resolved.parents:
        raise ValueError("data and WAL restore destinations must be separate, non-overlapping directories")
    for directory in (data_dir, wal_dir):
        if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
            raise ValueError("restore destination must be a real directory, not a symlink or file")
        if directory.exists() and any(directory.iterdir()):
            raise ValueError("restore destination must be empty")
    manifest = json.loads((bundle_dir / "manifest.json").read_text(encoding="utf-8"))
    key = _load_encryption_key(encryption_key_path)
    data_created = not data_dir.exists()
    wal_created = not wal_dir.exists()
    data_dir.parent.mkdir(parents=True, exist_ok=True)
    wal_dir.parent.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    wal_dir.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="adae-pitr-restore-", dir=data_dir.parent) as temp_dir:
            base_archive = Path(temp_dir) / "basebackup.tar.gz"
            for item in manifest["artifacts"]:
                logical = str(item["name"])
                relative = _safe_relative_name(str(item["ciphertext_file"]))
                if logical == "basebackup.tar.gz":
                    destination = base_archive
                elif logical.startswith("wal/"):
                    wal_name = logical[4:]
                    if not _WAL_NAME.fullmatch(wal_name):
                        raise ValueError("manifest contains an invalid WAL logical name")
                    destination = wal_dir / wal_name
                else:
                    raise ValueError("manifest contains an unsupported artifact type")
                result = _decrypt_file(bundle_dir / "artifacts" / relative, destination, key, logical)
                if result["plaintext_sha256"] != item["plaintext_sha256"] or result["plaintext_bytes"] != item["plaintext_bytes"]:
                    raise ValueError(f"decrypted artifact hash/size mismatch: {logical}")
            _safe_extract(base_archive, data_dir)
    except Exception:
        # Preserve no partial restore tree after any integrity or extraction failure.
        if data_created:
            shutil.rmtree(data_dir, ignore_errors=True)
        else:
            for child in data_dir.iterdir():
                shutil.rmtree(child, ignore_errors=True) if child.is_dir() and not child.is_symlink() else child.unlink(missing_ok=True)
        if wal_created:
            shutil.rmtree(wal_dir, ignore_errors=True)
        else:
            for child in wal_dir.iterdir():
                shutil.rmtree(child, ignore_errors=True) if child.is_dir() and not child.is_symlink() else child.unlink(missing_ok=True)
        raise
    return {**verification, "restore_data_dir": str(data_dir), "decrypted_wal_dir": str(wal_dir)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    keys = sub.add_parser("generate-keys")
    keys.add_argument("--out", type=Path, required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--bundle", type=Path, required=True)
    verify.add_argument("--encryption-key", type=Path, required=True)
    verify.add_argument("--trusted-public-key", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "generate-keys":
        print(json.dumps(generate_key_material(args.out), indent=2))
    else:
        print(json.dumps(verify_bundle(args.bundle, args.encryption_key, args.trusted_public_key), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
