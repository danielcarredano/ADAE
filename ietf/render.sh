#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
command -v xml2rfc >/dev/null 2>&1 || {
  echo "xml2rfc is required; install the pinned version with: python -m pip install xml2rfc==3.35.0" >&2
  exit 1
}
python - <<'PY'
from importlib.metadata import version
required = "3.35.0"
actual = version("xml2rfc")
if actual != required:
    raise SystemExit(f"xml2rfc {required} is required; found {actual}")
PY
xml2rfc --v3 draft-adae-agent-delegation-attestation-00.xml \
  --text draft-adae-agent-delegation-attestation-00.txt
xml2rfc --v3 draft-adae-agent-delegation-attestation-00.xml \
  --html draft-adae-agent-delegation-attestation-00.html
