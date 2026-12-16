import sys
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[1]


def _requirements(path: str) -> list[Requirement]:
    # uv places hashes on indented continuation lines. Skip index/include directives.
    return [
        Requirement(line.removesuffix('\\').strip())
        for line in (ROOT / path).read_text().splitlines()
        if line and line[0].isalnum()
    ]


def _check_lock(path: str, inputs: list[Requirement]) -> None:
    pins = {}
    for req in _requirements(path):
        if req.marker and not req.marker.evaluate():
            continue
        (pin,) = req.specifier
        assert pin.operator == '==', req
        pins[canonicalize_name(req.name)] = pin.version

    for req in inputs:
        if req.marker and not req.marker.evaluate():
            continue
        name = canonicalize_name(req.name)
        assert name in pins, f'{path} missing {req}'
        assert pins[name] in req.specifier, f'{path}: {pins[name]} does not satisfy {req}'
        if name == 'psycopg':
            if 'pool' in req.extras:
                assert 'psycopg-pool' in pins, path
            if 'binary' in req.extras and sys.implementation.name != 'pypy':
                assert 'psycopg-binary' in pins, path

    if 'psycopg-binary' in pins:
        assert pins['psycopg-binary'] == pins['psycopg'], path


def test_ci_lock_covers_project_extras_and_tools() -> None:
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']
    inputs = _requirements('requirements/ci.in')
    assert {'pip', 'setuptools'} <= {req.name for req in inputs}
    inputs.extend(Requirement(item) for item in project['dependencies'])
    for extra in ('test', 'host', 'spire', 'aws-kms', 'aws-rds'):
        inputs.extend(Requirement(item) for item in project['optional-dependencies'][extra])
    _check_lock('requirements/ci.txt', inputs)


def test_proof_lock_matches_inputs_and_constraints() -> None:
    inputs = _requirements('proof/requirements.in') + _requirements('proof/constraints.txt')
    _check_lock('proof/requirements.txt', inputs)


def test_ci_audits_the_full_installed_dependency_environment() -> None:
    workflow = (ROOT / '.github' / 'workflows' / 'ci.yml').read_text()
    assert 'pip freeze --all' in workflow
    assert 'requirements-audit.txt' in workflow
    assert 'pip-audit --strict --requirement' in workflow
    assert '--require-hashes -r requirements/ci.txt' in workflow
    assert 'set -euo pipefail' in workflow
    assert "grep -vE '^-e '" in workflow
    assert '--format cyclonedx-json --output build/security/python-sbom.cdx.json' in workflow
