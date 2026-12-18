"""Guard the separate verifier even when CI runs a newer Go than go.mod."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def check_baseline(module):
    for directive, floor in (("go", (1, 26, 12)), ("golang.org/x/net v", (0, 64, 0))):
        prefix = "go " if directive == "go" else directive
        versions = re.findall(
            rf"^[ \t]*(?:require[ \t]+)?{re.escape(prefix)}(\d+\.\d+\.\d+)(?=\s|$)",
            module, re.MULTILINE,
        )
        assert len(versions) == 1, directive
        assert tuple(map(int, versions[0].split("."))) >= floor, directive
    assert not re.search(r"^\s*replace\s", module, re.MULTILINE)


def test_go_module_security_baseline():
    check_baseline((ROOT / "interop/go/go.mod").read_text())


@pytest.mark.parametrize("line", [
    "go 1.26.0\nrequire golang.org/x/net v0.64.0",
    "go 1.26.12\nrequire golang.org/x/net v0.60.0",
    "go 1.26.12\nrequire golang.org/x/net v0.64.0\nreplace golang.org/x/net => ../net",
])
def test_reject_go_downgrades(line):
    with pytest.raises(AssertionError):
        check_baseline(line)
