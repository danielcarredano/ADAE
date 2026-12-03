from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .canonical_json import parse_json_strict
from .evidence import verify_execution_evidence_bundle, verify_witnessed_evidence


def main() -> None:
    parser = argparse.ArgumentParser(description="Independently verify an ADAE execution evidence bundle")
    parser.add_argument("evidence_file", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--trust", type=Path, help="independently provisioned witness policy JSON")
    mode.add_argument("--consistency-only", action="store_true", help="inspect unsigned hashes only")
    args = parser.parse_args()
    try:
        bundle: Any = parse_json_strict(args.evidence_file.read_bytes())
        result = (verify_execution_evidence_bundle(bundle) if args.consistency_only else
                  verify_witnessed_evidence(bundle, **parse_json_strict(args.trust.read_bytes())))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
        raise SystemExit(1) from exc
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
