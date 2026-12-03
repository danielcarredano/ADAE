"""Run the portable delegation profile against a local implementation adapter."""

import json
import subprocess
import sys
from pathlib import Path


def main(command):
    if not command:
        raise SystemExit("usage: python conformance/run.py ADAPTER [ARGS...]")
    failures = 0
    for path in sorted(Path(__file__).parent.glob("*-v1.json")):
        corpus = json.loads(path.read_text())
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
