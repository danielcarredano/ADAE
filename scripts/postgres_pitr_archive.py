"""Archive and retrieve signed encrypted PostgreSQL PITR bundles in Supabase Storage."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from postgres_pitr_bundle import (
    _canonical,
    _load_private_key,
    _load_public_key,
    _safe_relative_name,
    verify_bundle,
)

from ada_ledger.object_storage import (
    ObjectConflictError,
    ObjectIntegrityError,
    ObjectNotFoundError,
    ObjectStoreAuthorizationError,
    ObjectStoreError,
    StoredObject,
    SupabaseObjectStore,
)

DEFAULT_MAX_OBJECT_BYTES = 100 * 1024 * 1024
CATALOG_FORMAT = "adae-postgres-pitr-archive-v1"
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ObjectStore(Protocol):
    @staticmethod
    def content_key(tenant_id: str, artifact_id: str, payload: bytes, *, suffix: str = "enc") -> str: ...

    def put_if_absent(self, key: str, payload: bytes) -> StoredObject: ...

    def get(self, key: str, *, expected_sha256: str | None = None) -> bytes: ...


def _identifier(value: str, label: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value) or value in {".", ".."}:
        raise ValueError(f"invalid {label}")
    return value


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _fixed_catalog_keys(tenant_id: str, backup_id: str) -> tuple[str, str]:
    root = f"v1/{tenant_id}/catalog/{backup_id}"
    return f"{root}/catalog.json", f"{root}/catalog.sig"


def _put_verified(
    store: ObjectStore,
    key: str,
    payload: bytes,
    *,
    attempts: int = 3,
) -> StoredObject:
    """Create-only upload with bounded retry and mandatory remote read-back."""
    if attempts < 1 or attempts > 5:
        raise ValueError("attempts must be between 1 and 5")
    digest = _sha256(payload)
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            stored = store.put_if_absent(key, payload)
            remote = store.get(key, expected_sha256=digest)
            if len(remote) != len(payload):
                raise ObjectIntegrityError("remote object size differs from uploaded payload")
            return StoredObject(key, digest, len(remote), stored.created, stored.etag)
        except (ObjectConflictError, ObjectIntegrityError, ObjectNotFoundError, ObjectStoreAuthorizationError):
            raise
        except ObjectStoreError as exc:
            last_error = exc
            # A final chunk or HTTP response may be lost after Storage has committed
            # the object. Resolve that ambiguity by checking the deterministic key.
            try:
                remote = store.get(key, expected_sha256=digest)
                if len(remote) == len(payload):
                    return StoredObject(key, digest, len(remote), False)
                raise ObjectIntegrityError("remote object size differs from uploaded payload")
            except (ObjectIntegrityError, ObjectStoreAuthorizationError):
                raise
            except ObjectStoreError:
                pass
            if attempt + 1 < attempts:
                time.sleep(0.15 * (attempt + 1))
    raise ObjectStoreError(f"object upload did not verify after {attempts} attempts: {type(last_error).__name__}") from last_error


def archive_bundle(
    bundle_dir: Path,
    store: ObjectStore,
    *,
    tenant_id: str,
    backup_id: str,
    encryption_key_path: Path,
    trusted_public_key_path: Path,
    signing_private_key_path: Path,
    max_object_bytes: int = DEFAULT_MAX_OBJECT_BYTES,
    retry_attempts: int = 3,
) -> dict[str, Any]:
    """Verify a local PITR bundle, upload its ciphertext and publish a signed catalog last."""
    tenant_id = _identifier(tenant_id, "tenant identifier")
    backup_id = _identifier(backup_id, "backup identifier")
    if max_object_bytes < 1:
        raise ValueError("max_object_bytes must be positive")
    verification = verify_bundle(bundle_dir, encryption_key_path, trusted_public_key_path)
    manifest_bytes = (bundle_dir / "manifest.json").read_bytes().rstrip(b"\n")
    manifest = json.loads(manifest_bytes)
    signature_bytes = (bundle_dir / "manifest.sig").read_bytes().strip()

    _trusted_public, public_bytes = _load_public_key(trusted_public_key_path)
    private_key = _load_private_key(signing_private_key_path)
    derived_public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    if derived_public != public_bytes:
        raise ValueError("archive signing key does not match the trusted public key")

    pending: list[tuple[str, str, bytes, str]] = []

    def add_payload(logical_path: str, artifact_id: str, suffix: str, payload: bytes) -> None:
        if not payload:
            raise ValueError(f"archive object is empty: {logical_path}")
        if len(payload) > max_object_bytes:
            raise ValueError(
                f"archive object exceeds configured per-object limit ({len(payload)} > {max_object_bytes}): "
                f"{logical_path}"
            )
        key = store.content_key(tenant_id, artifact_id, payload, suffix=suffix)
        pending.append((logical_path, key, payload, suffix))

    add_payload("manifest.json", "manifest", "json", manifest_bytes)
    add_payload("manifest.sig", "manifest-signature", "sig", signature_bytes)
    artifact_inventory: list[dict[str, Any]] = []
    for item in manifest["artifacts"]:
        relative = _safe_relative_name(str(item["ciphertext_file"]))
        logical_path = f"artifacts/{relative}"
        payload = (bundle_dir / "artifacts" / relative).read_bytes()
        artifact_id = "artifact-" + re.sub(r"[^A-Za-z0-9._-]", "-", relative)
        add_payload(logical_path, artifact_id, "enc", payload)
        artifact_inventory.append({
            "path": logical_path,
            "logical_name": str(item["name"]),
            "sha256": _sha256(payload),
            "size_bytes": len(payload),
        })

    # All data objects are made durable/readable before the signed catalog pointer is published.
    uploaded: dict[str, dict[str, Any]] = {}
    for logical_path, key, payload, suffix in pending:
        stored = _put_verified(store, key, payload, attempts=retry_attempts)
        uploaded[logical_path] = {
            "key": stored.key,
            "sha256": stored.sha256,
            "size_bytes": stored.size_bytes,
        }

    manifest_ref = uploaded["manifest.json"]
    signature_ref = uploaded["manifest.sig"]
    for item in artifact_inventory:
        ref = uploaded[item["path"]]
        item.update(ref)

    catalog = {
        "format": CATALOG_FORMAT,
        "version": 1,
        "tenant_id": tenant_id,
        "backup_id": backup_id,
        "created_at": str(manifest["created_at"]),
        "manifest_sha256": verification["manifest_sha256"],
        "signing_key_fingerprint": verification["signing_key_fingerprint"],
        "manifest": manifest_ref,
        "manifest_signature": signature_ref,
        "artifacts": artifact_inventory,
        "metadata": manifest["metadata"],
    }
    catalog_bytes = _canonical(catalog)
    catalog_signature = private_key.sign(catalog_bytes)
    catalog_key, catalog_sig_key = _fixed_catalog_keys(tenant_id, backup_id)

    # Signature first, catalog last: a catalog key is the publication/commit marker.
    sig_stored = _put_verified(store, catalog_sig_key, catalog_signature, attempts=retry_attempts)
    catalog_stored = _put_verified(store, catalog_key, catalog_bytes, attempts=retry_attempts)
    return {
        "result": "archived",
        "catalog_key": catalog_stored.key,
        "catalog_signature_key": sig_stored.key,
        "catalog_sha256": _sha256(catalog_bytes),
        "manifest_sha256": verification["manifest_sha256"],
        "signing_key_fingerprint": verification["signing_key_fingerprint"],
        "object_count": len(pending) + 2,
        "artifact_count": len(artifact_inventory),
        "stored_ciphertext_bytes": sum(item["size_bytes"] for item in artifact_inventory),
        "stored_object_bytes": sum(ref["size_bytes"] for ref in uploaded.values()) + len(catalog_bytes) + len(catalog_signature),
        "tenant_id": tenant_id,
        "backup_id": backup_id,
        "created_at": catalog["created_at"],
    }


def _object_ref(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TypeError(f"archive catalog {label} reference is invalid")
    key = value.get("key")
    digest = value.get("sha256")
    size = value.get("size_bytes")
    if not isinstance(key, str) or not key or not SHA256.fullmatch(str(digest)):
        raise TypeError(f"archive catalog {label} reference is invalid")
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        raise ValueError(f"archive catalog {label} size is invalid")
    return {"key": key, "sha256": digest, "size_bytes": size}


def download_bundle(
    store: ObjectStore,
    *,
    tenant_id: str,
    backup_id: str,
    destination: Path,
    encryption_key_path: Path,
    trusted_public_key_path: Path,
    trusted_key_not_after: Any = None,
) -> dict[str, Any]:
    """Fetch a signed archive catalog and all bundle objects into a staged local bundle."""
    tenant_id = _identifier(tenant_id, "tenant identifier")
    backup_id = _identifier(backup_id, "backup identifier")
    catalog_key, catalog_sig_key = _fixed_catalog_keys(tenant_id, backup_id)
    catalog_bytes = store.get(catalog_key)
    signature = store.get(catalog_sig_key)

    public_key, public_bytes = _load_public_key(trusted_public_key_path)
    if len(signature) != 64:
        raise ValueError("archive catalog signature has an invalid length")
    try:
        public_key.verify(signature, catalog_bytes)
    except InvalidSignature as exc:
        raise ValueError("archive catalog signature verification failed") from exc
    try:
        catalog = json.loads(catalog_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("archive catalog is not valid JSON") from exc
    if _canonical(catalog) != catalog_bytes:
        raise ValueError("archive catalog is not in canonical JSON form")
    if (
        catalog.get("format") != CATALOG_FORMAT
        or catalog.get("version") != 1
        or catalog.get("tenant_id") != tenant_id
        or catalog.get("backup_id") != backup_id
    ):
        raise ValueError("archive catalog identity or format does not match the requested backup")
    fingerprint = hashlib.sha256(public_bytes).hexdigest()
    if catalog.get("signing_key_fingerprint") != fingerprint:
        raise ValueError("archive catalog signing-key fingerprint does not match trust anchor")

    manifest_ref = _object_ref(catalog.get("manifest"), "manifest")
    signature_ref = _object_ref(catalog.get("manifest_signature"), "manifest signature")
    artifact_refs = catalog.get("artifacts")
    if not isinstance(artifact_refs, list) or not artifact_refs:
        raise ValueError("archive catalog has no artifact inventory")

    destination = Path(destination)
    if destination.is_symlink() or (destination.exists() and (not destination.is_dir() or any(destination.iterdir()))):
        raise ValueError("bundle destination must be absent or an empty real directory")
    destination.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{destination.name}.restore-", dir=destination.parent))
    try:
        manifest_bytes = store.get(manifest_ref["key"], expected_sha256=manifest_ref["sha256"])
        if len(manifest_bytes) != manifest_ref["size_bytes"]:
            raise ObjectIntegrityError("downloaded manifest size differs from signed catalog")
        manifest_sig = store.get(signature_ref["key"], expected_sha256=signature_ref["sha256"])
        if len(manifest_sig) != signature_ref["size_bytes"]:
            raise ObjectIntegrityError("downloaded manifest signature size differs from signed catalog")
        (stage / "manifest.json").write_bytes(manifest_bytes + b"\n")
        (stage / "manifest.sig").write_bytes(manifest_sig)
        artifacts_dir = stage / "artifacts"
        artifacts_dir.mkdir()
        seen_paths: set[str] = set()
        for index, raw_ref in enumerate(artifact_refs):
            if not isinstance(raw_ref, dict):
                raise TypeError("archive catalog artifact reference is invalid")
            path_value = _safe_relative_name(str(raw_ref.get("path", "")))
            if not path_value.startswith("artifacts/"):
                raise ValueError("archive catalog artifact path is outside artifacts/")
            relative = _safe_relative_name(path_value[len("artifacts/"):])
            if path_value in seen_paths:
                raise ValueError("archive catalog contains duplicate artifact paths")
            seen_paths.add(path_value)
            ref = _object_ref(raw_ref, f"artifact {index}")
            payload = store.get(ref["key"], expected_sha256=ref["sha256"])
            if len(payload) != ref["size_bytes"]:
                raise ObjectIntegrityError(f"downloaded artifact size differs from catalog: {relative}")
            target = artifacts_dir / Path(*PurePosixPath(relative).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)

        bundle_check = verify_bundle(
            stage, encryption_key_path, trusted_public_key_path, trusted_key_not_after=trusted_key_not_after
        )
        if bundle_check["manifest_sha256"] != catalog.get("manifest_sha256"):
            raise ValueError("downloaded manifest digest differs from signed archive catalog")
        if bundle_check["signing_key_fingerprint"] != fingerprint:
            raise ValueError("downloaded bundle signer differs from archive catalog trust anchor")
        manifest = json.loads((stage / "manifest.json").read_text(encoding="utf-8"))
        expected_artifacts = {
            f"artifacts/{_safe_relative_name(str(item['ciphertext_file']))}": item
            for item in manifest["artifacts"]
        }
        if set(expected_artifacts) != seen_paths:
            raise ValueError("archive catalog artifact inventory does not match signed PITR manifest")
        for item in artifact_refs:
            signed_record = expected_artifacts[item["path"]]
            if item.get("logical_name") != signed_record["name"]:
                raise ValueError("archive catalog logical name differs from signed PITR manifest")
            if item.get("sha256") != signed_record["ciphertext_sha256"] or item.get("size_bytes") != signed_record["ciphertext_bytes"]:
                raise ObjectIntegrityError("archive catalog artifact metadata differs from signed PITR manifest")

        if destination.exists():
            destination.rmdir()
        os.replace(stage, destination)
        return {
            "result": "downloaded_and_verified",
            "catalog_sha256": _sha256(catalog_bytes),
            "manifest_sha256": bundle_check["manifest_sha256"],
            "signing_key_fingerprint": fingerprint,
            "artifact_count": bundle_check["artifact_count"],
            "wal_segment_count": bundle_check["wal_segment_count"],
            "destination": str(destination),
            "tenant_id": tenant_id,
            "backup_id": backup_id,
        }
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    archive = sub.add_parser("archive")
    archive.add_argument("--bundle", type=Path, required=True)
    archive.add_argument("--encryption-key", type=Path, required=True)
    archive.add_argument("--trusted-public-key", type=Path, required=True)
    archive.add_argument("--signing-private-key", type=Path, required=True)
    archive.add_argument("--tenant-id", required=True)
    archive.add_argument("--backup-id", required=True)
    restore = sub.add_parser("download")
    restore.add_argument("--destination", type=Path, required=True)
    restore.add_argument("--encryption-key", type=Path, required=True)
    restore.add_argument("--trusted-public-key", type=Path, required=True)
    restore.add_argument("--tenant-id", required=True)
    restore.add_argument("--backup-id", required=True)
    args = parser.parse_args()
    store = SupabaseObjectStore.from_env()
    try:
        if args.command == "archive":
            result = archive_bundle(
                args.bundle, store, tenant_id=args.tenant_id, backup_id=args.backup_id,
                encryption_key_path=args.encryption_key, trusted_public_key_path=args.trusted_public_key,
                signing_private_key_path=args.signing_private_key,
            )
        else:
            result = download_bundle(
                store, tenant_id=args.tenant_id, backup_id=args.backup_id, destination=args.destination,
                encryption_key_path=args.encryption_key, trusted_public_key_path=args.trusted_public_key,
            )
        print(json.dumps(result, indent=2, sort_keys=True))
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
