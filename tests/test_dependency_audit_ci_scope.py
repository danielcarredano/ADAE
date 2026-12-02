from pathlib import Path


def test_ci_audits_the_full_installed_dependency_environment() -> None:
    workflow = (Path(__file__).resolve().parents[1] / '.github' / 'workflows' / 'ci.yml').read_text()
    assert 'pip freeze --all' in workflow
    assert 'requirements-audit.txt' in workflow
    assert 'pip-audit --strict --requirement' in workflow
    assert 'pip==26.3' in workflow
    assert 'set -euo pipefail' in workflow
    assert 'setuptools==84.2.1' in workflow
    assert "grep -vE '^-e '" in workflow
    assert '--format cyclonedx-json --output build/security/python-sbom.cdx.json' in workflow
