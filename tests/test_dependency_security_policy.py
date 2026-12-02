import tomllib
from importlib.metadata import version
from pathlib import Path

from packaging.requirements import Requirement
from packaging.version import Version


def _cryptography_requirement() -> Requirement:
    project = tomllib.loads(Path('pyproject.toml').read_text())['project']
    requirements = [Requirement(item) for item in project['dependencies']]
    matches = [item for item in requirements if item.name.lower() == 'cryptography']
    assert len(matches) == 1
    return matches[0]


def test_cryptography_manifest_excludes_versions_below_50_0_2() -> None:
    requirement = _cryptography_requirement()
    assert Version('50.0.2') in requirement.specifier
    for rejected in ('46.0.7', '49.0.0', '51.0.0'):
        assert Version(rejected) not in requirement.specifier


def test_installed_cryptography_version_satisfies_manifest() -> None:
    requirement = _cryptography_requirement()
    assert Version(version('cryptography')) in requirement.specifier
