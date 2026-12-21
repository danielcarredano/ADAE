import json
from pathlib import Path

from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / 'cloudflare' / 'adae-trust-coordinator'


def test_node_version_file_pins_the_ci_supported_runtime() -> None:
    assert (ROOT / '.node-version').read_text().strip() == '22.24.0'


def test_worker_manifest_and_lockfile_are_in_sync() -> None:
    manifest = json.loads((WORKER / 'package.json').read_text())
    lock = json.loads((WORKER / 'package-lock.json').read_text())
    assert lock['lockfileVersion'] == 3
    assert manifest['version'] == '0.1.0'
    assert lock['packages']['']['version'] == manifest['version']
    assert lock['packages']['']['name'] == manifest['name']
    workflow = (ROOT / '.github' / 'workflows' / 'ci.yml').read_text()
    assert 'node-version-file: ".node-version"' in workflow
    assert 'npm install --global' not in workflow
    assert 'npm ci --no-fund' in workflow
    assert 'npm install --no-package-lock' not in workflow
    pins = manifest['devDependencies']
    assert 'wrangler' in pins
    assert lock['packages']['']['devDependencies'] == pins
    for name, pin in pins.items():
        assert str(Version(pin)) == pin
        assert lock['packages'][f'node_modules/{name}']['version'] == pin
    assert Version(lock['packages']['node_modules/ws']['version']) >= Version('8.23.0')
