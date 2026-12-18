from __future__ import annotations

import json
import sys
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
from postgres_pitr_bundle import (
    _safe_extract,
    create_bundle,
    generate_key_material,
    restore_bundle,
    validate_wal_range,
    verify_bundle,
)

SEGMENT_SIZE = 16 * 1024 * 1024
WAL = ["000000010000000000000001", "000000010000000000000002", "000000010000000000000003"]


@pytest.fixture
def pitr_fixture(tmp_path: Path):
    base = tmp_path / "base"
    wal = tmp_path / "wal"
    bundle = tmp_path / "bundle"
    keys = tmp_path / "trust-material"
    base.mkdir()
    wal.mkdir()
    (base / "PG_VERSION").write_text("17\n", encoding="ascii")
    (base / "global").mkdir()
    (base / "global" / "pg_control").write_bytes(b"isolated-control-file")
    for index, name in enumerate(WAL):
        (wal / name).write_bytes(f"wal-segment-{index}-".encode() * 1000)
    paths = generate_key_material(keys)
    metadata = {
        "postgres_version": "17.12",
        "system_identifier": "7483920193847502938",
        "timeline": 1,
        "start_lsn": "0/1000028",
        "end_lsn": "0/30000A0",
        "wal_segment_size": SEGMENT_SIZE,
        "required_wal_segments": [WAL[2], WAL[0], WAL[1]],
        "recovery_target_time": "2026-12-01T20:00:00Z",
    }
    return tmp_path, base, wal, bundle, paths, metadata


def test_signed_encrypted_bundle_round_trip(pitr_fixture):
    tmp_path, base, wal, bundle, paths, metadata = pitr_fixture
    manifest = create_bundle(
        base, wal, bundle, Path(paths["encryption_key"]), Path(paths["signing_private_key"]),
        Path(paths["trusted_public_key"]), metadata,
    )
    assert manifest["metadata"]["required_wal_segments"] == WAL
    assert verify_bundle(bundle, Path(paths["encryption_key"]), Path(paths["trusted_public_key"]))["result"] == "verified"
    restored = restore_bundle(
        bundle, Path(paths["encryption_key"]), Path(paths["trusted_public_key"]),
        tmp_path / "restored-data", tmp_path / "restored-wal",
    )
    assert restored["wal_segment_count"] == 3
    assert (tmp_path / "restored-data" / "PG_VERSION").read_text() == "17\n"
    assert (tmp_path / "restored-data" / "global" / "pg_control").read_bytes() == b"isolated-control-file"
    for name in WAL:
        assert (tmp_path / "restored-wal" / name).read_bytes() == (wal / name).read_bytes()
    assert (Path(paths["encryption_key"]).stat().st_mode & 0o777) == 0o600
    assert (Path(paths["signing_private_key"]).stat().st_mode & 0o777) == 0o600
    assert all((bundle / "artifacts" / item).exists() for item in ["basebackup.tar.gz.aead", *[f"wal/{name}.aead" for name in WAL]])


def test_ciphertext_tamper_is_detected_before_restore(pitr_fixture):
    _, base, wal, bundle, paths, metadata = pitr_fixture
    create_bundle(base, wal, bundle, Path(paths["encryption_key"]), Path(paths["signing_private_key"]),
                  Path(paths["trusted_public_key"]), metadata)
    artifact = bundle / "artifacts" / "wal" / f"{WAL[0]}.aead"
    payload = bytearray(artifact.read_bytes())
    payload[-5] ^= 0x80
    artifact.write_bytes(payload)
    with pytest.raises(ValueError, match="hash/size mismatch"):
        verify_bundle(bundle, Path(paths["encryption_key"]), Path(paths["trusted_public_key"]))


def test_missing_wal_segment_is_detected(pitr_fixture):
    _, base, wal, bundle, paths, metadata = pitr_fixture
    create_bundle(base, wal, bundle, Path(paths["encryption_key"]), Path(paths["signing_private_key"]),
                  Path(paths["trusted_public_key"]), metadata)
    (bundle / "artifacts" / "wal" / f"{WAL[1]}.aead").unlink()
    with pytest.raises(ValueError, match="artifact is missing"):
        verify_bundle(bundle, Path(paths["encryption_key"]), Path(paths["trusted_public_key"]))


def test_wrong_encryption_key_cannot_restore(pitr_fixture, tmp_path: Path):
    _, base, wal, bundle, paths, metadata = pitr_fixture
    create_bundle(base, wal, bundle, Path(paths["encryption_key"]), Path(paths["signing_private_key"]),
                  Path(paths["trusted_public_key"]), metadata)
    other = generate_key_material(tmp_path / "other-keys")
    with pytest.raises(ValueError, match="authentication failed"):
        restore_bundle(
            bundle, Path(other["encryption_key"]), Path(paths["trusted_public_key"]),
            tmp_path / "wrong-key-data", tmp_path / "wrong-key-wal",
        )


def test_expired_trust_anchor_is_rejected(pitr_fixture):
    _, base, wal, bundle, paths, metadata = pitr_fixture
    create_bundle(base, wal, bundle, Path(paths["encryption_key"]), Path(paths["signing_private_key"]),
                  Path(paths["trusted_public_key"]), metadata)
    with pytest.raises(ValueError, match="expired"):
        verify_bundle(
            bundle, Path(paths["encryption_key"]), Path(paths["trusted_public_key"]),
            trusted_key_not_after=datetime.now(UTC) - timedelta(seconds=1),
        )


def test_trusted_public_key_must_match_signer(pitr_fixture, tmp_path: Path):
    _, base, wal, bundle, paths, metadata = pitr_fixture
    create_bundle(base, wal, bundle, Path(paths["encryption_key"]), Path(paths["signing_private_key"]),
                  Path(paths["trusted_public_key"]), metadata)
    other = generate_key_material(tmp_path / "other-keys")
    with pytest.raises(ValueError, match="fingerprint"):
        verify_bundle(bundle, Path(paths["encryption_key"]), Path(other["trusted_public_key"]))


def test_reordered_wal_input_is_canonicalized_and_gap_rejected():
    assert validate_wal_range([WAL[2], WAL[0], WAL[1]], SEGMENT_SIZE) == WAL
    with pytest.raises(ValueError, match="missing or reordered"):
        validate_wal_range([WAL[0], WAL[2]], SEGMENT_SIZE)
    with pytest.raises(ValueError, match="duplicate"):
        validate_wal_range([WAL[0], WAL[0]], SEGMENT_SIZE)


def test_manifest_mutation_invalidates_ed25519_signature(pitr_fixture):
    _, base, wal, bundle, paths, metadata = pitr_fixture
    create_bundle(base, wal, bundle, Path(paths["encryption_key"]), Path(paths["signing_private_key"]),
                  Path(paths["trusted_public_key"]), metadata)
    manifest_path = bundle / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["metadata"]["system_identifier"] = "attacker-controlled"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="signature verification failed"):
        verify_bundle(bundle, Path(paths["encryption_key"]), Path(paths["trusted_public_key"]))


def test_unmanifested_artifact_is_rejected(pitr_fixture):
    _, base, wal, bundle, paths, metadata = pitr_fixture
    create_bundle(base, wal, bundle, Path(paths["encryption_key"]), Path(paths["signing_private_key"]),
                  Path(paths["trusted_public_key"]), metadata)
    (bundle / "artifacts" / "unexpected.bin").write_bytes(b"untracked")
    with pytest.raises(ValueError, match="unmanifested"):
        verify_bundle(bundle, Path(paths["encryption_key"]), Path(paths["trusted_public_key"]))


def test_restore_refuses_nonempty_or_overlapping_destinations(pitr_fixture):
    tmp_path, base, wal, bundle, paths, metadata = pitr_fixture
    create_bundle(base, wal, bundle, Path(paths["encryption_key"]), Path(paths["signing_private_key"]),
                  Path(paths["trusted_public_key"]), metadata)
    data_dir = tmp_path / "already-used"
    wal_dir = tmp_path / "wal"
    data_dir.mkdir()
    marker = data_dir / "keep.txt"
    marker.write_text("do not overwrite", encoding="utf-8")
    with pytest.raises(ValueError, match="must be empty"):
        restore_bundle(bundle, Path(paths["encryption_key"]), Path(paths["trusted_public_key"]), data_dir, wal_dir)
    assert marker.read_text(encoding="utf-8") == "do not overwrite"
    with pytest.raises(ValueError, match="non-overlapping"):
        restore_bundle(bundle, Path(paths["encryption_key"]), Path(paths["trusted_public_key"]), data_dir, data_dir)


def test_tar_path_traversal_is_rejected(tmp_path: Path):
    archive = tmp_path / "hostile.tar.gz"
    payload = b"should not escape"
    with tarfile.open(archive, "w:gz") as tar:
        info = tarfile.TarInfo("../../escaped.txt")
        info.size = len(payload)
        import io
        tar.addfile(info, io.BytesIO(payload))
    destination = tmp_path / "restore"
    with pytest.raises(ValueError, match="unsafe member"):
        _safe_extract(archive, destination)
    assert not (tmp_path.parent / "escaped.txt").exists()


def test_bundle_creation_rejects_mismatched_signing_pair(pitr_fixture, tmp_path: Path):
    _, base, wal, bundle, paths, metadata = pitr_fixture
    other = generate_key_material(tmp_path / "different-signer")
    with pytest.raises(ValueError, match="does not match"):
        create_bundle(
            base, wal, bundle, Path(paths["encryption_key"]), Path(paths["signing_private_key"]),
            Path(other["trusted_public_key"]), metadata,
        )


def test_wal_inventory_rejects_cross_timeline_segments():
    with pytest.raises(ValueError, match="mix WAL timelines"):
        validate_wal_range([WAL[0], "000000020000000000000002"], SEGMENT_SIZE)


def test_restore_copies_bytes_without_applying_tar_metadata(tmp_path: Path):
    import io

    archive = tmp_path / "base.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        info = tarfile.TarInfo("base/PG_VERSION")
        info.mode = 0o4777
        info.size = 2
        tar.addfile(info, io.BytesIO(b"17"))
    _safe_extract(archive, tmp_path / "restore")
    result = tmp_path / "restore/base/PG_VERSION"
    assert result.read_bytes() == b"17"
    assert result.stat().st_mode & 0o7777 == 0o600


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE])
def test_restore_rejects_non_regular_entries_before_copy(tmp_path: Path, kind: bytes):
    archive = tmp_path / "base.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.addfile(tarfile.TarInfo("first"))
        info = tarfile.TarInfo("second")
        info.type = kind
        info.linkname = "first"
        tar.addfile(info)
    with pytest.raises(ValueError, match="unsafe member"):
        _safe_extract(archive, tmp_path / "restore")
    assert not (tmp_path / "restore/first").exists()
