#!/usr/bin/env bash
# Local-only: disposable Docker volumes, synthetic credentials and simulated effects.
set -euo pipefail
cd "$(dirname "$0")/../.."
command -v curl >/dev/null || { echo "curl is required." >&2; exit 2; }
command -v docker >/dev/null || { echo 'Docker is required.' >&2; exit 2; }
docker info >/dev/null
scratch=$(mktemp -d)
name="adae-walkthrough-${scratch##*.}"
socket="$name-socket"
results="$name-results"
image=adae-delegation-walkthrough:local
out="$PWD/build/delegation-walkthrough"
cleanup() {
  docker rm -f "$name-pg" "$name-demo" >/dev/null 2>&1 || :
  docker volume rm "$socket" "$results" >/dev/null 2>&1 || :
  rm -rf "$scratch"
}
trap cleanup EXIT
rm -rf "$out"
mkdir -p "$out"
chmod 0711 "$scratch"
curl --fail --silent --show-error --location --retry 2 \
  https://github.com/spiffe/spire/releases/download/v1.16.0/spire-1.16.0-linux-amd64-musl.tar.gz \
  -o "$scratch/spire.tar.gz"
echo "7bcf5e167151a1fc58293768462b44e155ba8784214582aefa6adf18c633d1d5  $scratch/spire.tar.gz" | sha256sum --check -
chmod 0644 "$scratch/spire.tar.gz"
docker build --network "${ADAE_WALKTHROUGH_BUILD_NETWORK:-default}" -f examples/delegation_walkthrough/Dockerfile -t "$image" .
docker volume create "$socket" >/dev/null
docker volume create "$results" >/dev/null
docker run -d --name "$name-pg" --network none -v "$socket:/var/run/postgresql" \
  -e POSTGRES_HOST_AUTH_METHOD=trust postgres:17@sha256:2c8b5bd9fc09bfde001dd6a6f7cd19294a20be098d555b64c945a1de8a233a49 >/dev/null
ready=0
for ((i=0;i<60;i++)); do
  if docker exec "$name-pg" pg_isready -q && [[ $(docker exec "$name-pg" cat /proc/1/comm) == postgres ]]; then ready=1; break; fi
  sleep 1
done
[[ $ready == 1 ]] || { echo 'Disposable PostgreSQL did not become ready.' >&2; exit 1; }
docker run --name "$name-demo" --network none -v "$socket:/var/run/postgresql" -v "$results:/out" -v "$scratch/spire.tar.gz:/opt/spire.tar.gz:ro" \
  -e ADA_TEST_BASE_DATABASE_URL='postgresql://postgres@localhost/postgres?user=postgres&host=/var/run/postgresql' \
  "$image" bash -eu -c '
    python examples/agent_sdks/check.py
    export ADA_TEST_DATABASE_URL="$(python -c "import os; from supabase_layout import create_layout_database; print(create_layout_database(os.environ[\"ADA_TEST_BASE_DATABASE_URL\"], prefix=\"walkthrough\"))")"
    bash scripts/run_live_spire_independent_workloads.sh --walkthrough /out
  '
echo 'Verifying the exported bundle in a separate network-disabled container:'
docker run --rm --network none -v "$results:/out:ro" "$image" bash -eu -c '
  python examples/delegation_walkthrough/verify_sdk.py /out --policy /out/delegation-policy.json
  adae-verify-evidence --consistency-only /out/evidence.json > /tmp/consistency.json
  adae-verify-evidence --trust /out/trust-policy.json /out/witnessed-evidence.json > /tmp/authenticated.json
  python - <<"PY"
import json
from pathlib import Path
consistent = json.loads(Path("/tmp/consistency.json").read_text())
authenticated = json.loads(Path("/tmp/authenticated.json").read_text())
assert consistent["valid"] and not consistent["authenticated"]
assert authenticated["valid"] and authenticated["authenticated"]
assert not authenticated["authorization_verified"]
import sys
sys.path.insert(0, "/app/examples/delegation_walkthrough")
from verify_delegation import verify
directory = Path("/out")
trust = json.loads((directory / "delegation-policy.json").read_text())
verify(directory, trust)
for wrong in [{"root_key": trust["receipt_key"]}, {"tenant_id": "different"}, {"resource": "account:other"}]:
    try:
        verify(directory, {**trust, **wrong})
    except ValueError:
        pass
    else:
        raise RuntimeError("wrong delegation trust policy accepted")
from ada_ledger.evidence import verify_witnessed_evidence
package = json.loads(Path("/out/witnessed-evidence.json").read_text())
policy = json.loads(Path("/out/trust-policy.json").read_text())
package["bundle"]["receipt_context"]["action_digest"] = "0" * 64
try:
    verify_witnessed_evidence(package, **policy)
except ValueError:
    pass
else:
    raise RuntimeError("tampered evidence unexpectedly accepted")
print("Receipt signature: valid; consistency: valid; synthetic witness authentication: valid")
print("Tampered evidence: rejected; signed delegation and scope at receipt time: verified; wrong trust policies: rejected")
PY
'
docker cp "$name-demo:/out/." "$out/"
echo "Public test evidence saved to: $out"
