#!/usr/bin/env bash
set -euo pipefail

# Opt-in integration test: disposable local SPIRE server/agent, two distinct
# UID-attested workloads, no customer or hosted SPIRE deployment.
if [[ "$EUID" -ne 0 ]]; then
  echo "Run as root; the workload processes are dropped to UIDs 2201 and 2202." >&2
  exit 2
fi
if [[ -z "${ADA_TEST_DATABASE_URL:-}" ]]; then
  echo "ADA_TEST_DATABASE_URL is required for live PQ TLS observer durable nonce verification." >&2
  exit 2
fi
for bin in curl sha256sum tar openssl setpriv awk sed python; do
  command -v "$bin" >/dev/null 2>&1 || { echo "Missing command: $bin" >&2; exit 2; }
done

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "${1:-}" == "--walkthrough" ]]; then walkthrough=1; shift; else walkthrough=0; fi
if [[ "$#" -ge 1 ]]; then report_path="$1"; else report_path="$repo_root/build/verification/live-spire-independent-workloads.json"; fi
mkdir -p "$(dirname "$report_path")"

spire_version="1.16.0"
archive="spire-$spire_version-linux-amd64-musl.tar.gz"
archive_sha256="7bcf5e167151a1fc58293768462b44e155ba8784214582aefa6adf18c633d1d5"
lab_dir="$(mktemp -d /tmp/adae-live-spire.XXXXXX)"
chmod 0711 "$lab_dir"  # allow the isolated non-root workloads to traverse to the 0777 Workload API socket
server_pid=""
agent_pid=""
go_server_pid=""

traffic_pid=""
cleanup() {
  set +e
  if [[ -n "$traffic_pid" ]]; then kill "$traffic_pid" 2>/dev/null; wait "$traffic_pid" 2>/dev/null; fi
  if [[ -n "$go_server_pid" ]]; then kill "$go_server_pid" 2>/dev/null; wait "$go_server_pid" 2>/dev/null; fi
  if [[ -n "$agent_pid" ]]; then kill "$agent_pid" 2>/dev/null; wait "$agent_pid" 2>/dev/null; fi
  if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null; wait "$server_pid" 2>/dev/null; fi
  if [[ "${ADAE_KEEP_LIVE_SPIRE_LAB:-0}" == "1" ]]; then
    echo "Preserved disposable SPIRE lab for debugging: $lab_dir" >&2
  else
    rm -rf "$lab_dir"
  fi
}
trap cleanup EXIT INT TERM

spire_dir="$lab_dir/spire"
mkdir -p "$spire_dir" "$lab_dir/server-data" "$lab_dir/agent-data" "$lab_dir/conf/server" "$lab_dir/conf/agent" "$lab_dir/logs"
if [[ -n "${ADAE_SPIRE_ARCHIVE:-}" ]]; then
  cp "$ADAE_SPIRE_ARCHIVE" "$lab_dir/$archive"
else
  curl --fail --silent --show-error --location --retry 2 \
    "https://github.com/spiffe/spire/releases/download/v$spire_version/$archive" \
    --output "$lab_dir/$archive"
fi
echo "$archive_sha256  $lab_dir/$archive" | sha256sum --check -
tar -xzf "$lab_dir/$archive" --directory "$spire_dir" --strip-components=1
test -x "$spire_dir/bin/spire-server"
test -x "$spire_dir/bin/spire-agent"

openssl ecparam -name prime256v1 -genkey -noout -out "$lab_dir/conf/server/upstream-ca.key"
openssl req -new -x509 -key "$lab_dir/conf/server/upstream-ca.key" -sha256 -days 3650 \
  -subj "/CN=ADAE disposable SPIRE upstream CA/O=ADAE Test Lab" \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out "$lab_dir/conf/server/upstream-ca.crt"
chmod 0600 "$lab_dir/conf/server/upstream-ca.key"
cp "$lab_dir/conf/server/upstream-ca.crt" "$lab_dir/conf/agent/bootstrap-bundle.pem"

server_socket="$lab_dir/server-api.sock"
agent_socket="$lab_dir/agent.sock"
cat > "$lab_dir/conf/server/server.conf" <<EOF
server {
  bind_address = "127.0.0.1"
  bind_port = "8081"
  socket_path = "$server_socket"
  trust_domain = "example.org"
  data_dir = "$lab_dir/server-data"
  log_level = "INFO"
}
plugins {
  DataStore "sql" {
    plugin_data {
      database_type = "sqlite3"
      connection_string = "$lab_dir/server-data/datastore.sqlite3"
    }
  }
  NodeAttestor "join_token" { plugin_data {} }
  KeyManager "memory" { plugin_data = {} }
  UpstreamAuthority "disk" {
    plugin_data {
      key_file_path = "$lab_dir/conf/server/upstream-ca.key"
      cert_file_path = "$lab_dir/conf/server/upstream-ca.crt"
    }
  }
}
EOF
cat > "$lab_dir/conf/agent/agent.conf" <<EOF
agent {
  data_dir = "$lab_dir/agent-data"
  log_level = "INFO"
  server_address = "127.0.0.1"
  server_port = "8081"
  socket_path = "$agent_socket"
  trust_bundle_path = "$lab_dir/conf/agent/bootstrap-bundle.pem"
  trust_domain = "example.org"
}
plugins {
  NodeAttestor "join_token" { plugin_data {} }
  KeyManager "disk" { plugin_data { directory = "$lab_dir/agent-data" } }
  WorkloadAttestor "unix" { plugin_data {} }
}
EOF

"$spire_dir/bin/spire-server" run -config "$lab_dir/conf/server/server.conf" > "$lab_dir/logs/server.log" 2>&1 &
server_pid=$!
server_ready=0
for _ in $(seq 1 160); do
  if "$spire_dir/bin/spire-server" healthcheck -socketPath "$server_socket" >/dev/null 2>&1; then server_ready=1; break; fi
  if ! kill -0 "$server_pid" 2>/dev/null; then cat "$lab_dir/logs/server.log" >&2; exit 1; fi
  sleep 0.25
done
if [[ "$server_ready" -ne 1 ]]; then cat "$lab_dir/logs/server.log" >&2; echo "SPIRE server did not become healthy." >&2; exit 1; fi

join_token="$("$spire_dir/bin/spire-server" token generate -socketPath "$server_socket" -spiffeID spiffe://example.org/adae-lab-agent | awk '/Token:/ {print $2}')"
test -n "$join_token"
"$spire_dir/bin/spire-agent" run -config "$lab_dir/conf/agent/agent.conf" -joinToken "$join_token" > "$lab_dir/logs/agent.log" 2>&1 &
agent_pid=$!
unset join_token

agent_ready=0
for _ in $(seq 1 160); do
  if "$spire_dir/bin/spire-agent" healthcheck -socketPath "$agent_socket" >/dev/null 2>&1; then agent_ready=1; break; fi
  if ! kill -0 "$agent_pid" 2>/dev/null; then cat "$lab_dir/logs/agent.log" >&2; exit 1; fi
  sleep 0.25
done
if [[ "$agent_ready" -ne 1 ]]; then cat "$lab_dir/logs/agent.log" >&2; echo "SPIRE agent did not become healthy." >&2; exit 1; fi

parent_id="$(sed -n 's/.*Node attestation was successful.*spiffe_id="\([^"]*\)".*/\1/p' "$lab_dir/logs/agent.log" | tail -1)"
test -n "$parent_id"
server_entry_output="$("$spire_dir/bin/spire-server" entry create -socketPath "$server_socket" -parentID "$parent_id" \
  -spiffeID spiffe://example.org/ns/production/sa/adae-inbound-server \
  -selector unix:uid:2201 -dns localhost -x509SVIDTTL 900)"
client_entry_output="$("$spire_dir/bin/spire-server" entry create -socketPath "$server_socket" -parentID "$parent_id" \
  -spiffeID spiffe://example.org/ns/production/sa/adae-outbound-client \
  -selector unix:uid:2202 -x509SVIDTTL 900 -jwtSVIDTTL 900)"
server_entry_id="$(printf '%s\n' "$server_entry_output" | awk -F: '/Entry ID/ {gsub(/[[:space:]]/, "", $2); print $2; exit}')"
client_entry_id="$(printf '%s\n' "$client_entry_output" | awk -F: '/Entry ID/ {gsub(/[[:space:]]/, "", $2); print $2; exit}')"
test -n "$server_entry_id" && test -n "$client_entry_id"

# Registration writes are committed by the server before every agent has
# necessarily refreshed its workload cache. Do not race the first workload
# API subscription against that propagation window: poll as each real UID and
# require the exact credential type before launching the mTLS workers.
wait_for_workload_credential() {
  local uid="$1" credential="$2" label="$3" attempt=0
  local -a extra_args=()
  if [[ "$credential" == "jwt" ]]; then
    extra_args=(-audience adae-gateway)
  elif [[ "$credential" == "x509" ]]; then
    extra_args=(-silent)
  else
    echo "Unsupported SPIRE workload credential type: $credential" >&2
    return 2
  fi
  while [[ "$attempt" -lt 80 ]]; do
    attempt=$((attempt + 1))
    if setpriv --reuid "$uid" --regid "$uid" --clear-groups \
      "$spire_dir/bin/spire-agent" api fetch "$credential" \
      -socketPath "$agent_socket" "${extra_args[@]}" \
      >"$lab_dir/logs/${label}-${credential}-readiness.log" 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "SPIRE did not issue the $credential credential to UID $uid ($label)." >&2
  tail -40 "$lab_dir/logs/${label}-${credential}-readiness.log" >&2 || true
  return 1
}
wait_for_workload_credential 2201 x509 adae-inbound-server
wait_for_workload_credential 2202 x509 adae-outbound-client
wait_for_workload_credential 2202 jwt adae-outbound-client

if [[ "$walkthrough" == 1 ]]; then
  worker_root="$lab_dir/worker"
  mkdir -p "$worker_root/scripts" "$worker_root/tests" "$worker_root/src" "$worker_root/examples"
  cp "$repo_root/scripts/check_live_spire_ca_rotation.py" "$worker_root/scripts/"
  cp "$repo_root/tests/adae_testkit.py" "$worker_root/tests/"
  cp "$repo_root"/examples/delegation_walkthrough/*.py "$worker_root/examples/"
  cp -a "$repo_root/src/." "$worker_root/src/"
  chmod -R a+rX "$worker_root"
  for role in server client; do
    if [[ "$role" == server ]]; then uid=2201; spiffe=spiffe://example.org/ns/production/sa/adae-inbound-server; else uid=2202; spiffe=spiffe://example.org/ns/production/sa/adae-outbound-client; fi
    install -d -m 0700 -o "$uid" -g "$uid" "$lab_dir/$role"
    setpriv --reuid "$uid" --regid "$uid" --clear-groups env PYTHONPATH="$worker_root/src:$worker_root/tests" \
      python "$worker_root/scripts/check_live_spire_ca_rotation.py" snapshot --socket "$agent_socket" --spiffe-id "$spiffe" --output-dir "$lab_dir/$role" >/dev/null
  done
  setpriv --reuid 2202 --regid 2202 --clear-groups env PYTHONPATH="$worker_root/src:$worker_root/tests" \
    python "$worker_root/examples/walkthrough.py" jwt-snapshot --socket "$agent_socket" --output "$lab_dir/client/jwt.json"
  PYTHONPATH="$worker_root/src:$worker_root/tests" python "$worker_root/examples/walkthrough.py" run \
    --server-snapshot "$lab_dir/server" --client-snapshot "$lab_dir/client" --jwt-snapshot "$lab_dir/client/jwt.json" --agent-socket "$agent_socket" --output "$report_path"
  exit 0
fi

mkdir -p "$lab_dir/results"
# GitHub-hosted runners keep /home/runner private from the unprivileged
# workload UIDs. Stage only the worker's import tree and shared vector into
# the already-traversable disposable lab directory; never chmod the checkout.
worker_root="$lab_dir/worker"
mkdir -p "$worker_root/scripts" "$worker_root/src" "$worker_root/tests" "$worker_root/conformance/vectors"
cp "$repo_root/scripts/check_live_spire_outbound.py" "$worker_root/scripts/check_live_spire_outbound.py"
cp "$repo_root/scripts/check_live_spire_ca_rotation.py" "$worker_root/scripts/check_live_spire_ca_rotation.py"
cp "$repo_root/scripts/check_live_spire_durable_revocation.py" "$worker_root/scripts/check_live_spire_durable_revocation.py"
cp "$repo_root/scripts/check_live_spire_pq_tls_proxy.py" "$worker_root/scripts/check_live_spire_pq_tls_proxy.py"
cp "$repo_root/scripts/live_spire_signed_soak.py" "$worker_root/scripts/"
cp "$repo_root/tests/adae_testkit.py" "$worker_root/tests/adae_testkit.py"
cp -a "$repo_root/src/." "$worker_root/src/"
cp "$repo_root/conformance/vectors/delegation.json" "$worker_root/conformance/vectors/delegation.json"
chmod -R a+rX "$worker_root"
chmod 0755 "$worker_root"
ADAE_SPIFFE_WORKLOAD_API_SOCKET="$agent_socket" python "$worker_root/scripts/check_live_spire_outbound.py" \
  --project-root "$worker_root" --socket "$agent_socket" --server-name localhost --timeout 35 --worker-timeout 25 \
  --result-dir "$lab_dir/results" --report-file "$lab_dir/raw-report.json"

# Exercise the independent Go verifier through the real SPIRE Workload API.
# The server runs as UID 2201 and the client as UID 2202, matching the two
# separately-attested registration entries above.
(
  cd "$repo_root/interop/go"
  go build -trimpath -o "$lab_dir/adae-spire-cross-layer" ./cmd/adae-spire-cross-layer
)
go_port="$(python - <<'PY'
import socket
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
)"
install -d -m 0700 -o 2201 -g 2201 "$lab_dir/go-server"
install -d -m 0700 -o 2202 -g 2202 "$lab_dir/go-client"
go_ready="$lab_dir/go-server/go-server-ready.json"
go_server_report="$lab_dir/go-server/go-server-report.json"
go_client_report="$lab_dir/go-client/go-client-report.json"
setpriv --reuid 2201 --regid 2201 --clear-groups \
  "$lab_dir/adae-spire-cross-layer" --mode server --socket "$agent_socket" \
  --repo-root "$worker_root" --port "$go_port" --ready-file "$go_ready" \
  --report-file "$go_server_report" > "$lab_dir/logs/go-server.log" 2>&1 &
go_server_pid=$!
for _ in $(seq 1 160); do
  if [[ -s "$go_ready" ]]; then break; fi
  if ! kill -0 "$go_server_pid" 2>/dev/null; then cat "$lab_dir/logs/go-server.log" >&2; exit 1; fi
  sleep 0.25
done
if [[ ! -s "$go_ready" ]]; then cat "$lab_dir/logs/go-server.log" >&2; echo "Go SPIRE cross-layer server did not become ready." >&2; exit 1; fi
setpriv --reuid 2202 --regid 2202 --clear-groups \
  "$lab_dir/adae-spire-cross-layer" --mode client --socket "$agent_socket" \
  --repo-root "$worker_root" --port "$go_port" --report-file "$go_client_report"
kill "$go_server_pid" 2>/dev/null || true
wait "$go_server_pid" 2>/dev/null || true
go_server_pid=""

source "$repo_root/scripts/lib_live_spire_ca_rotation.sh"
run_live_spire_ca_rotation

# Exercise the actual Go TLS proxy after CA rollover. The ASGI-side verifier
# independently checks the peer SVID chain, signed ML-DSA observer JWS and
# request binding; a classical-only client must fail without fallback.
pq_tls_proxy_report="$lab_dir/pq-tls-proxy-live.json"
PYTHONPATH="$worker_root/src" python "$worker_root/scripts/check_live_spire_pq_tls_proxy.py" \
  --workload-api-socket "$agent_socket" \
  --trust-bundle "$rotation_dir/new-client/trust-bundle.pem" \
  --lab-dir "$lab_dir" \
  --go-module "$repo_root/interop/go" \
  --json-out "$pq_tls_proxy_report"

# Exercise durable certificate-fingerprint revocation with the post-rotation
# SPIRE SVIDs. This uses only the disposable PostgreSQL CI fixture.
if [[ -z "${ADA_TEST_DATABASE_URL:-}" ]]; then
  echo "ADA_TEST_DATABASE_URL is required for the live durable certificate-revocation test." >&2
  exit 2
fi
durable_revocation_report="$lab_dir/durable-certificate-revocation.json"
PYTHONPATH="$worker_root/src" ADA_TEST_DATABASE_URL="$ADA_TEST_DATABASE_URL" \
  python "$worker_root/scripts/check_live_spire_durable_revocation.py" \
    --server-snapshot "$rotation_dir/new-server" \
    --client-snapshot "$rotation_dir/new-client" \
    --server-name localhost \
    --json-out "$durable_revocation_report"

python - "$lab_dir/raw-report.json" "$report_path" "$spire_version" "$archive_sha256" \
  "$go_client_report" "$go_ready" "$rotation_dir/ca-rotation-evidence.json" \
  "$rotation_go_client_report" "$rotation_go_ready" "$durable_revocation_report" \
  "$pq_tls_proxy_report" <<'PY'
import datetime
import json
import os
import sys
from pathlib import Path

raw_path, output_path, version, archive_sha256, go_client_path, go_ready_path, rotation_path, rotated_go_client_path, rotated_go_ready_path, durable_revocation_path, pq_tls_proxy_path = sys.argv[1:]
run = json.loads(Path(raw_path).read_text(encoding="utf-8"))
go_client = json.loads(Path(go_client_path).read_text(encoding="utf-8"))
go_ready = json.loads(Path(go_ready_path).read_text(encoding="utf-8"))
rotation = json.loads(Path(rotation_path).read_text(encoding="utf-8"))
rotated_go_client = json.loads(Path(rotated_go_client_path).read_text(encoding="utf-8"))
rotated_go_ready = json.loads(Path(rotated_go_ready_path).read_text(encoding="utf-8"))
durable_revocation = json.loads(Path(durable_revocation_path).read_text(encoding="utf-8"))
pq_tls_proxy = json.loads(Path(pq_tls_proxy_path).read_text(encoding="utf-8"))
if run.get("status") != "passed" or run.get("same_identity_used_for_both_roles") is not False:
    raise SystemExit(f"live SPIRE independent-workload test did not pass: {run}")
if run.get("client", {}).get("http_status") != 200:
    raise SystemExit("client did not receive HTTP 200")
if run.get("server", {}).get("verified_client_spiffe_id") != run.get("client_spiffe_id"):
    raise SystemExit("server did not verify the expected client identity")
if run.get("client", {}).get("peer_spiffe_id") != run.get("server_spiffe_id"):
    raise SystemExit("client did not verify the expected server identity")
if go_client.get("status") != "passed" or go_client.get("http_status") != 200:
    raise SystemExit(f"independent Go live SPIRE cross-layer test did not pass: {go_client}")
if go_client.get("spiffe_id") != "spiffe://example.org/ns/production/sa/adae-outbound-client":
    raise SystemExit("Go Workload API client received the wrong client SPIFFE ID")
if go_client.get("peer_spiffe_id") != go_client.get("spiffe_id"):
    raise SystemExit("Go cross-layer server did not bind the peer to the client's TLS SPIFFE ID")
if go_client.get("application_principal") != "agent:c":
    raise SystemExit("Go cross-layer server did not bind the configured application principal")
if go_client.get("forged_identity_headers_sent_and_ignored") is not True:
    raise SystemExit("Go cross-layer test did not exercise forged identity headers")
if go_ready.get("server_spiffe_id") != "spiffe://example.org/ns/production/sa/adae-inbound-server":
    raise SystemExit("Go Workload API server received the wrong server SPIFFE ID")
if rotation.get("status") != "passed":
    raise SystemExit(f"live SPIRE CA rotation/pruning test did not pass: {rotation}")
if rotated_go_client.get("status") != "passed" or rotated_go_client.get("http_status") != 200:
    raise SystemExit(f"Go cross-layer verifier did not pass after CA rotation: {rotated_go_client}")
if rotated_go_ready.get("server_spiffe_id") != go_ready.get("server_spiffe_id"):
    raise SystemExit("Go server SPIFFE identity changed unexpectedly across CA rotation")
if durable_revocation.get("status") != "passed":
    raise SystemExit(f"live SPIRE durable certificate revocation did not pass: {durable_revocation}")
if pq_tls_proxy.get("status") != "passed" or pq_tls_proxy.get("negotiated_group") != "X25519MLKEM768":
    raise SystemExit(f"live SPIRE PQ TLS proxy observer check did not pass: {pq_tls_proxy}")
if pq_tls_proxy.get("observer_attestation_verified_independently") is not True or pq_tls_proxy.get("classical_only_fallback_denied") is not True:
    raise SystemExit("live SPIRE PQ TLS proxy did not independently verify the observer or block classical fallback")
if pq_tls_proxy.get("durable_nonce_store") != "postgresql" or pq_tls_proxy.get("durable_nonce_replay_denied") is not True:
    raise SystemExit("live SPIRE PQ TLS proxy did not prove durable PostgreSQL nonce consumption and replay denial")
evidence = {
    "schema_version": "adae.live-spire-independent-workloads.evidence.v1",
    "generated_at": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
    "spire_version": version,
    "release_archive": {"name": f"spire-{version}-linux-amd64-musl.tar.gz", "sha256": archive_sha256, "sha256_verified_before_execution": True},
    "environment": {
        "type": "disposable local SPIRE server and agent",
        "trust_domain": "example.org",
        "server_process_uid": run["server_process_uid"],
        "client_process_uid": run["client_process_uid"],
        "customer_or_hosted_systems_used": False,
        "temporary_lab_removed_after_run": os.environ.get("ADAE_KEEP_LIVE_SPIRE_LAB", "0") != "1",
        "temporary_lab_preserved_for_debug": os.environ.get("ADAE_KEEP_LIVE_SPIRE_LAB", "0") == "1",
    },
    "limitations": {
        "workload_api_crls_published": run["server"].get("crls_published_by_workload_api", 0),
        "live_spire_crl_publication_or_revocation_tested": False,
        "ca_rollover_in_this_run": True,
    },
    "run": run,
    "go_cross_layer": {
        "status": "passed",
        "server": go_ready,
        "client": go_client,
        "live_workload_api_used": True,
        "separate_server_client_uids": [2201, 2202],
        "forged_identity_headers_ignored": True,
        "application_authentication": "fixed trusted lab principal; production host supplies validated OAuth subject",
        "after_ca_rotation": {"server": rotated_go_ready, "client": rotated_go_client},
    },
    "ca_rotation": rotation,
    "durable_certificate_revocation": durable_revocation,
    "pq_tls_proxy": pq_tls_proxy,
}
Path(output_path).parent.mkdir(parents=True, exist_ok=True)
Path(output_path).write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n", encoding="utf-8")
print(json.dumps(evidence, sort_keys=True, indent=2))
PY
echo "Evidence saved to: $report_path"
