from pathlib import Path


def test_ci_audits_the_full_installed_dependency_environment() -> None:
    root = Path(__file__).resolve().parents[1]
    workflow = (root / '.github' / 'workflows' / 'ci.yml').read_text()
    lock = (root / 'requirements' / 'ci.txt').read_text()
    assert 'pip freeze --all' in workflow
    assert 'requirements-audit.txt' in workflow
    assert 'pip-audit --strict --requirement' in workflow
    assert '--require-hashes -r requirements/ci.txt' in workflow
    assert '\npip==26.3.1 ' in lock
    assert 'set -euo pipefail' in workflow
    assert '\nsetuptools==84.2.1 ' in lock
    assert "grep -vE '^-e '" in workflow
    assert '--format cyclonedx-json --output build/security/python-sbom.cdx.json' in workflow
