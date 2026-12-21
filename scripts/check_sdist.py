"""Require exactly the committed source files plus Hatch's generated metadata."""
import subprocess
import sys
import tarfile
from pathlib import Path


def check(archive: Path) -> None:
    prefix = archive.name.removesuffix(".tar.gz") + "/"
    tracked = subprocess.check_output(["git", "ls-tree", "-rz", "--name-only", "HEAD"])
    expected = set(tracked.decode().rstrip("\0").split("\0")) | {"PKG-INFO"}
    subprocess.run(["git", "diff", "--exit-code", "--quiet", "HEAD", "--"], check=True)
    with tarfile.open(archive, "r:gz") as source:
        for entry in source:
            path = entry.name.removeprefix(prefix)
            if not entry.isfile() or not entry.name.startswith(prefix) or path not in expected:
                raise ValueError(f"Unexpected or duplicate archive member: {entry.name!r}")
            expected.remove(path)
            if path != "PKG-INFO" and source.extractfile(entry).read() != Path(path).read_bytes():
                raise ValueError(f"Changed source file: {path!r}")
    if expected:
        raise ValueError(f"Missing archive members: {sorted(expected)}")


if __name__ == "__main__":
    _, filename = sys.argv
    check(Path(filename))
