"""Reported versions must follow the package version in pyproject.toml."""
import tomllib
from pathlib import Path

import conformance
from ada_ledger.host_runtime import package_version

ROOT = Path(__file__).resolve().parents[1]


def _project_version() -> str:
    return tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]


def test_host_runtime_reports_the_package_version() -> None:
    assert package_version() == _project_version()


def test_conformance_suite_reports_the_package_version() -> None:
    assert conformance.__version__ == _project_version()
