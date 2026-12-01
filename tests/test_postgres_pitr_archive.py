from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
from postgres_pitr_archive import archive_bundle, download_bundle
from postgres_pitr_bundle import create_bundle, generate_key_material, restore_bundle

from ada_ledger.object_storage import (
    ObjectConflictError,
    ObjectIntegrityError,
    ObjectNotFoundError,
    ObjectStoreError,
    StoredObject,
    SupabaseObjectStore,
)

WAL = [
    "000000010000000000000001",
    "000000010000000000000002",
    "000000010000000000000003",
]


class MemoryStore:
    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.fail_after_write_once: set[str] = set()
        self.corrupt_after_write: set[str] = set()
        self.put_calls = 0

    @staticmethod
    def content_key(tenant_id: str, artifact_id: str, payload: bytes, *, suffix: str = "enc") -> str:
        return SupabaseObjectStore.content_key(tenant_id, artifact_id, payload, suffix=suffix)

    def put_if_absent(self, key: str, payload: bytes) -> StoredObject:
        self.put_calls += 1
        current = self.objects.get(key)
        if current is not None and current != payload:
            raise ObjectConflictError("immutable object key already contains different bytes")
        self.objects.setdefault(key, payload)
        if key in self.corrupt_after_write:
            self.objects[key] = b"corrupted"
        if key in self.fail_after_write_once:
            self.fail_after_write_once.remove(key)
            raise ObjectStoreError("simulated lost response after committed upload")
        return StoredObject(key, __import__("hashlib").sha256(payload).hexdigest(), len(payload), current is None)

    def get(self, key: str, *, expected_sha256: str | None = None) -> bytes:
        if key not in self.objects:
            raise ObjectNotFoundError("object not found")
        payload = self.objects[key]
        if expected_sha256 is not None:
            import hashlib
            if hashlib.sha256(payload).hexdigest() != expected_sha256:
                raise ObjectIntegrityError("downloaded object SHA-256 does not match manifest")
        return payload


@pytest.fixture
def bundle_fixture(tmp_path: Path):
    base = tmp_path / "basebackup"
    wal = tmp_path / "wal"
    bundle = tmp_path / "bundle"
    keys_dir = tmp_path / "keys"
    base.mkdir()
    wal.mkdir()
    (base / "PG_VERSION").write_text("17\n", encoding="ascii")
    (base / "global").mkdir()
    (base / "global" / "pg_control").write_bytes(b"synthetic-postgres-control")
    for index, name in enumerate(WAL):
        (wal / name).write_bytes((f"wal-segment-{index}-" * 1000).encode())
    keys = generate_key_material(keys_dir)
    metadata = {
        "postgres_version": "17.12",
        "system_identifier": "7483920193847502938",
        "timeline": 1,
        "backup_start_wal": WAL[0],
        "pitr_end_wal": WAL[-1],
        "start_lsn": "0/1000028",
        "pitr_end_lsn": "0/30000A0",
        "wal_segment_size": 16 * 1024 * 1024,
        "required_wal_segments": list(reversed(WAL)),
        "recovery_target_time": "2026-12-01T20:00:00Z",
    }
    create_bundle(
        base,
        wal,
        bundle,
        Path(keys["encryption_key"]),
        Path(keys["signing_private_key"]),
        Path(keys["trusted_public_key"]),
        metadata,
    )
    return tmp_path, bundle, keys, metadata


def _archive(bundle_fixture, store: MemoryStore, **kwargs):
    _, bundle, keys, _ = bundle_fixture
    return archive_bundle(
        bundle,
        store,
        tenant_id="tenant-a",
        backup_id="backup-001",
        encryption_key_path=Path(keys["encryption_key"]),
        trusted_public_key_path=Path(keys["trusted_public_key"]),
        signing_private_key_path=Path(keys["signing_private_key"]),
        **kwargs,
    )


def test_signed_archive_round_trip_restores_downloaded_pitr_bundle(bundle_fixture):
    root, bundle, keys, _ = bundle_fixture
    store = MemoryStore()
    archived = _archive(bundle_fixture, store)
    downloaded = root / "downloaded"
    result = download_bundle(
        store,
        tenant_id="tenant-a",
        backup_id="backup-001",
        destination=downloaded,
        encryption_key_path=Path(keys["encryption_key"]),
        trusted_public_key_path=Path(keys["trusted_public_key"]),
    )
    assert archived["result"] == "archived"
    assert archived["artifact_count"] == 4
    assert result["result"] == "downloaded_and_verified"
    assert result["manifest_sha256"] == archived["manifest_sha256"]
    assert (downloaded / "manifest.json").read_bytes() == (bundle / "manifest.json").read_bytes()
    restored = restore_bundle(
        downloaded,
        Path(keys["encryption_key"]),
        Path(keys["trusted_public_key"]),
        root / "restored-data",
        root / "restored-wal",
    )
    assert restored["result"] == "verified"
    assert (root / "restored-data" / "PG_VERSION").read_text(encoding="ascii") == "17\n"
    assert (root / "restored-data" / "global" / "pg_control").read_bytes() == b"synthetic-postgres-control"
    for name in WAL:
        assert (root / "restored-wal" / name).read_bytes() == (root / "wal" / name).read_bytes()


def test_interrupted_upload_retries_idempotently_and_catalog_is_published_last(bundle_fixture):
    store = MemoryStore()
    _, bundle, _, _ = bundle_fixture
    manifest = json.loads((bundle / "manifest.json").read_text())
    first = (bundle / "artifacts" / manifest["artifacts"][0]["ciphertext_file"]).read_bytes()
    key = store.content_key("tenant-a", "artifact-" + manifest["artifacts"][0]["ciphertext_file"], first)
    store.fail_after_write_once.add(key)
    result = _archive(bundle_fixture, store)
    assert result["result"] == "archived"
    assert store.objects[key] == first
    assert result["catalog_key"] in store.objects
    assert store.put_calls == result["object_count"]


def test_corrupted_uploaded_object_prevents_catalog_publication(bundle_fixture):
    store = MemoryStore()
    _, bundle, _, _ = bundle_fixture
    manifest = json.loads((bundle / "manifest.json").read_text())
    relative = manifest["artifacts"][0]["ciphertext_file"]
    payload = (bundle / "artifacts" / relative).read_bytes()
    key = store.content_key("tenant-a", "artifact-" + relative.replace("/", "-"), payload)
    store.corrupt_after_write.add(key)
    with pytest.raises(ObjectIntegrityError):
        _archive(bundle_fixture, store)
    assert not any("/catalog/" in key for key in store.objects)


def test_missing_remote_artifact_fails_closed_without_partial_destination(bundle_fixture):
    root, _, keys, _ = bundle_fixture
    store = MemoryStore()
    _archive(bundle_fixture, store)
    catalog_key = next(key for key in store.objects if key.endswith("/catalog.json"))
    catalog = json.loads(store.objects[catalog_key])
    artifact_key = catalog["artifacts"][0]["key"]
    del store.objects[artifact_key]
    destination = root / "should-not-exist"
    with pytest.raises(ObjectNotFoundError):
        download_bundle(
            store, tenant_id="tenant-a", backup_id="backup-001", destination=destination,
            encryption_key_path=Path(keys["encryption_key"]),
            trusted_public_key_path=Path(keys["trusted_public_key"]),
        )
    assert not destination.exists()
    assert not list(root.glob(".should-not-exist.restore-*"))


def test_tampered_catalog_and_wrong_trust_anchor_are_rejected(bundle_fixture):
    _, _, keys, _ = bundle_fixture
    store = MemoryStore()
    _archive(bundle_fixture, store)
    catalog_key = next(key for key in store.objects if key.endswith("/catalog.json"))
    catalog = json.loads(store.objects[catalog_key])
    catalog["metadata"]["system_identifier"] = "attacker"
    store.objects[catalog_key] = json.dumps(catalog, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(ValueError, match="signature verification failed"):
        download_bundle(
            store, tenant_id="tenant-a", backup_id="backup-001", destination=Path("/tmp/unused-archive-test"),
            encryption_key_path=Path(keys["encryption_key"]),
            trusted_public_key_path=Path(keys["trusted_public_key"]),
        )


def test_wrong_trust_anchor_is_rejected(bundle_fixture, tmp_path: Path):
    root, _, keys, _ = bundle_fixture
    store = MemoryStore()
    _archive(bundle_fixture, store)
    other_keys = generate_key_material(tmp_path / "other-keys")
    with pytest.raises(ValueError, match="signature verification failed"):
        download_bundle(
            store, tenant_id="tenant-a", backup_id="backup-001", destination=root / "wrong-trust",
            encryption_key_path=Path(keys["encryption_key"]),
            trusted_public_key_path=Path(other_keys["trusted_public_key"]),
        )
    assert not (root / "wrong-trust").exists()


def test_oversized_archive_object_is_rejected_before_any_upload(bundle_fixture):
    store = MemoryStore()
    with pytest.raises(ValueError, match="exceeds configured per-object limit"):
        _archive(bundle_fixture, store, max_object_bytes=128)
    assert store.objects == {}


def test_existing_nonempty_restore_destination_is_never_modified(bundle_fixture):
    root, _, keys, _ = bundle_fixture
    store = MemoryStore()
    _archive(bundle_fixture, store)
    destination = root / "existing"
    destination.mkdir()
    marker = destination / "keep.txt"
    marker.write_text("keep", encoding="utf-8")
    with pytest.raises(ValueError, match="absent or an empty"):
        download_bundle(
            store, tenant_id="tenant-a", backup_id="backup-001", destination=destination,
            encryption_key_path=Path(keys["encryption_key"]),
            trusted_public_key_path=Path(keys["trusted_public_key"]),
        )
    assert marker.read_text(encoding="utf-8") == "keep"


def test_archive_refuses_same_backup_id_with_different_bundle_bytes(bundle_fixture, tmp_path: Path):
    store = MemoryStore()
    _archive(bundle_fixture, store)
    root, _bundle, keys, metadata = bundle_fixture
    # A modified but still valid signed backup cannot reuse the same published catalog identity.
    source = root / "basebackup"
    (source / "extra-file").write_bytes(b"different bytes")
    replacement = root / "replacement-bundle"
    create_bundle(
        source, root / "wal", replacement,
        Path(keys["encryption_key"]), Path(keys["signing_private_key"]), Path(keys["trusted_public_key"]), metadata,
    )
    with pytest.raises(ObjectConflictError):
        archive_bundle(
            replacement, store, tenant_id="tenant-a", backup_id="backup-001",
            encryption_key_path=Path(keys["encryption_key"]),
            trusted_public_key_path=Path(keys["trusted_public_key"]),
            signing_private_key_path=Path(keys["signing_private_key"]),
        )
