"""Run the portable delegation profile against a local implementation adapter."""

import json
import subprocess
import sys
from pathlib import Path


def main(command):
    if not command:
        raise SystemExit("usage: python conformance/run.py ADAPTER [ARGS...]")
    failures = 0
    directory = Path(__file__).parent
    profiles = sorted(directory.glob("*-v1.json"))
    required = {"binding-v1.json", "delegation-v1.json", "revocation-v1.json"}
    missing = required.difference(path.name for path in profiles)
    if missing:
        raise SystemExit(f"missing conformance profiles: {', '.join(sorted(missing))}")
    for path in profiles:
        corpus = json.loads(path.read_text())
        if not corpus["cases"]:
            raise SystemExit(f"empty conformance profile: {path.name}")
        for case in corpus["cases"]:
            try:
                run = subprocess.run(
                    command,
                    input=json.dumps({**corpus["defaults"], **case["input"]}),
                    text=True,
                    capture_output=True,
                    timeout=10,
                    check=True,
                )
                passed = json.loads(run.stdout) == {"decision": case["expected"]}
            except (ValueError, OSError, subprocess.SubprocessError):
                passed = False
            print(("PASS" if passed else "FAIL"), case["id"])
            failures += not passed
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
