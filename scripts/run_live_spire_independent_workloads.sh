#!/usr/bin/env bash
set -euo pipefail

# Opt-in integration test: disposable local SPIRE server/agent, two distinct
# UID-attested workloads, no customer or hosted SPIRE deployment.
if [[ "$EUID" -ne 0 ]]; then
  echo "Run as root; the workload processes are dropped to UIDs 2201 and 2202." >&2
  exit 2
fi
for bin in curl sha256sum tar openssl setpriv awk sed python; do
  command -v "$bin" >/dev/null 2>&1 || { echo "Missing command: $bin" >&2; exit 2; }
done

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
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

cleanup() {
  set +e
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
curl --fail --silent --show-error --location --retry 2 \
  "https://github.com/spiffe/spire/releases/download/v$spire_version/$archive" \
  --output "$lab_dir/$archive"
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

mkdir -p "$lab_dir/results"
ADAE_SPIFFE_WORKLOAD_API_SOCKET="$agent_socket" python "$repo_root/scripts/check_live_spire_outbound.py" \
  --socket "$agent_socket" --server-name localhost --timeout 35 --worker-timeout 25 \
  --result-dir "$lab_dir/results" --report-file "$lab_dir/raw-report.json"

# Exercise the independent Go verifier through the real SPIRE Workload API.
# The server runs as UID 2201 and the client as UID 2202, matching the two
# separately-attested registration entries above