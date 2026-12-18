"""Check two signed lab receipts and their local execution records offline."""

import argparse
import json
from pathlib import Path

from verify_delegation import verify_record


def verify_sdk(results, chain, policy):
    if set(results) != {"openai", "claude"}:
        raise ValueError("both SDK observations required")
    seen = set()
    for name, row in results.items():
        bundle = row["bundle"]
        verify_record(bundle, row["receipt_jws"], chain, policy)
        if bundle["action_jti"] in seen:
            raise ValueError("expected a separate receipt per SDK")
        seen.add(bundle["action_jti"])
        if not (
            row["status"] == bundle["attempt"]["status"] == "succeeded"
            and row["other_sdk"] == "replay_denied"
            and row["after_revocation"] == "denied"
            and type(row["effect_count"]) is int
            and row["effect_count"] == 1
        ):
            raise ValueError(f"unexpected {name} observation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    args = parser.parse_args()
    results = json.loads((args.directory / "sdk-results.json").read_text())
    chain = json.loads((args.directory / "delegation.json").read_text())
    policy = json.loads(args.policy.read_text())
    verify_sdk(results, chain, policy)
    print("PASS: two distinct signed SDK receipts, delegation scope and event consistency")
    results["claude"]["receipt_jws"] = results["openai"]["receipt_jws"]
    try:
        verify_sdk(results, chain, policy)
    except ValueError:
        print("PASS: swapped receipt rejected")
    else:
        raise RuntimeError("mismatched SDK receipt accepted")
