"""Check distribution integrity in a disposable Git repository."""
import io
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

CHECK = Path(__file__).resolve().parents[1] / "scripts" / "check_sdist.py"


@pytest.mark.parametrize("case", ["clean", "extra", "missing", "duplicate", "changed"])
def test_sdist_manifest(tmp_path, case):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True)

    git("init", "-q")
    (tmp_path / "source").write_bytes(b"tracked")
    git("add", "source")
    git("-c", "user.name=Fixture", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
    members = ["PKG-INFO", "source"]
    if case == "extra":
        members.append(".hypothesis/cache")
    elif case == "missing":
        members.remove("source")
    elif case == "duplicate":
        members.append("source")
    archive = tmp_path / "example.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name in members:
            entry = tarfile.TarInfo("example/" + name)
            data = b"edited" if case == "changed" else b"tracked"
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    result = subprocess.run(
        [sys.executable, CHECK, archive], cwd=tmp_path, capture_output=True, check=False
    )
    if case == "clean":
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0 and b"ValueError" in result.stderr
