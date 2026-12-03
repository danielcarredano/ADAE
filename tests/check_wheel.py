"""Check the release wheel carries the exact SQL and JSON shipped in the checkout."""

import sys
from pathlib import Path
from zipfile import ZipFile


def main(wheel):
    root = Path(__file__).resolve().parents[1]
    with ZipFile(wheel) as archive:
        for directory, suffix in (
            ("migrations", ".sql"),
            ("database/baselines", ".sql"),
            ("schemas", ".json"),
        ):
            sources = sorted((root / directory).glob(f"*{suffix}"))
            prefix = f"ada_ledger/resources/{directory}/"
            expected = [prefix + path.name for path in sources]
            actual = sorted(
                name for name in archive.namelist()
                if name.startswith(prefix) and name.endswith(suffix)
            )
            if not sources or actual != expected:
                raise SystemExit(f"Wheel manifest differs from source: {directory}")
            for path, name in zip(sources, expected, strict=True):
                if archive.read(name) != path.read_bytes():
                    raise SystemExit(f"Wheel contents differ from source: {name}")


if __name__ == "__main__":
    main(sys.argv[1])
