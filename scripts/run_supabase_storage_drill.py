from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from ada_ledger.object_storage import (
    ObjectConflictError,
    ObjectIntegrityError,
    SupabaseObjectStore,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run an append-only Supabase Storage conformance drill")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--prefix", required=True, help="Exact RLS-authorized drill prefix, e.g. drill/<random-token>")
    args = parser.parse_args()
    prefix = args.prefix.strip("/")
    if not prefix.startswith("drill/") or ".." in prefix.split("/"):
        raise SystemExit("--prefix must be a safe drill/<token> path covered by a temporary RLS policy")

    store = SupabaseObjectStore.from_env()
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    plaintext = b"ADAE encrypted backup storage verification v1\n" + secrets.token_bytes(8192)
    key = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(12)
    associated_data = b"ADAE-SUPABASE-STORAGE-DRILL-V1"
    ciphertext = nonce + AESGCM(key).encrypt(nonce, plaintext, associated_data)
    digest = hashlib.sha256(ciphertext).hexdigest()
    object_key = f"{prefix}/{digest}.enc"

    first = store.put_if_absent(object_key, ciphertext)
    if not first.created:
        raise RuntimeError("first upload unexpectedly found an existing object")
    downloaded = store.get(object_key, expected_sha256=digest)
    if downloaded != ciphertext:
        raise RuntimeError("downloaded bytes differ from uploaded ciphertext")

    duplicate = store.put_if_absent(object_key, ciphertext)
    if duplicate.created:
        raise RuntimeError("identical retry was not recognized as an idempotent duplicate")

    try:
        store.put_if_absent(object_key, ciphertext + b"tamper")
    except ObjectConflictError:
        conflict_rejected = True
    else:
        raise RuntimeError("different bytes were accepted at an existing immutable key")

    status, _body, _headers = store._request(
        "POST",
        object_key,
        body=b"overwrite-attempt",
        headers={
            "Content-Type": "application/octet-stream",
            "Cache-Control": "no-store",
            "x-upsert": "true",
        },
    )
    if status not in {400, 401, 403}:
        raise RuntimeError(f"RLS did not reject an overwrite attempt (HTTP {status})")
    after_overwrite = store.get(object_key, expected_sha256=digest)
    if after_overwrite != ciphertext:
        raise RuntimeError("overwrite attempt changed the stored object")

    try:
        store.get(object_key, expected_sha256="0" * 64)
    except ObjectIntegrityError:
        digest_mismatch_rejected = True
    else:
        raise RuntimeError("download integrity check accepted a mismatched digest")

    evidence = {
        "format": "adae-supabase-storage-drill-v1",
        "timestamp": datetime.now(UTC).isoformat(),
        "provider": "supabase-storage",
        "bucket": store.bucket,
        "object_key": object_key,
        "ciphertext_sha256": digest,
        "ciphertext_bytes": len(ciphertext),
        "upload_created": first.created,
        "readback_hash_match": hashlib.sha256(downloaded).hexdigest() == digest,
        "identical_retry_idempotent": not duplicate.created,
        "different_content_conflict_rejected": conflict_rejected,
        "overwrite_rejected_http_status": status,
        "stored_object_unchanged_after_overwrite": True,
        "manifest_digest_mismatch_rejected": digest_mismatch_rejected,
        "encryption": "AES-256-GCM (ephemeral drill key; not retained)",
        "notes": [
            "The bucket is private; the drill requires a temporary path-scoped RLS INSERT/SELECT policy.",
            "The adapter exposes no overwrite or delete method and always sends x-upsert=false.",
            "The live drill key is ephemeral and not stored; payload is synthetic, not customer data.",
            "Supabase Storage does not support native S3 versioning or object lock; immutability is application/RLS enforced, not provider WORM.",
        ],
    }
    rendered = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
