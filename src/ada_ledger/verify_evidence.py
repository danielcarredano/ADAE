from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .evidence import EvidenceVerificationError, verify_execution_evidence_bundle


def main() -> None:
    parser = argparse.ArgumentParser(description="Independently verify an ADAE execution evidence bundle")
    parser.add_argument("evidence_file", type=Path)
    args = parser.parse_args()
    try:
        bundle: Any = json.loads(args.evidence_file.read_text(encoding="utf-8"))
        result = verify_execution_evidence_bundle(bundle)
    except (OSError, json.JSONDecodeError, EvidenceVerificationError) as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
        raise SystemExit(1) from exc
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
