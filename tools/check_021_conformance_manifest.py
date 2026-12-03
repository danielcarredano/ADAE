"""Verify the committed ADAE 0.21 conformance corpus manifest."""
from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "conformance" / "manifest.json"


def main() -> int:
    manifest: dict[str, Any] = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("profile") != "adae-conformance-corpus/1":
        raise SystemExit("unsupported conformance manifest profile")
    seen_ids: set[str] = set()
    suite_counts: Counter[str] = Counter()
    file_count = 0
    for item in manifest.get("files", []):
        relative = Path(item["path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise SystemExit(f"unsafe corpus path: {relative}")
        path = ROOT / relative
        if not path.is_file():
            raise SystemExit(f"manifest file missing: {relative}")
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != item.get("sha256"):
            raise SystemExit(f"SHA-256 mismatch: {relative}")
        vectors = json.loads(raw)
        ids = [vector["id"] for vector in vectors]
        if ids != item.get("vector_ids"):
            raise SystemExit(f"vector identifier mismatch: {relative}")
        if len(ids) != len(set(ids)) or seen_ids.intersection(ids):
            raise SystemExit(f"duplicate vector identifier in {relative}")
        seen_ids.update(ids)
        suite_counts.update(vector["suite"] for vector in vectors)
        file_count += 1
    expected_suites = manifest.get("suite_counts", {})
    if dict(sorted(suite_counts.items())) != expected_suites:
        raise SystemExit("suite counts do not match manifest")
    if len(seen_ids) != manifest.get("vector_count"):
        raise SystemExit("total vector count does not match manifest")
    print(f"Verified {file_count} vector files and {len(seen_ids)} unique vectors across {len(suite_counts)} suites.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
