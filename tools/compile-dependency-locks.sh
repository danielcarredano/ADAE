#!/usr/bin/env bash
# Refresh from public PyPI with uv. See requirements/README.md.
set -euo pipefail
cd "$(dirname "$0")/.."
compile() {
  uv pip compile --no-config --default-index https://pypi.org/simple \
    --python-version 3.11 --universal --generate-hashes --no-header --no-annotate --emit-index-url "$@"
}
compile pyproject.toml requirements/base.in -o requirements/base.txt
compile pyproject.toml requirements/host.in --extra host -o requirements/host.txt
compile pyproject.toml requirements/ci.in --extra test --extra host --extra spire \
  --extra aws-kms --extra aws-rds -o requirements/ci.txt
compile requirements/release.in -o requirements/release.txt
compile proof/requirements.in -o proof/requirements.txt
compile pyproject.toml examples/contextforge_plugin/requirements.in -o examples/contextforge_plugin/requirements.txt
