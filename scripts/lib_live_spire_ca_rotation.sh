# Sourced by run_live_spire_independent_workloads.sh. Uses the live lab variables
# established by the parent script and leaves the rotated agent running for cleanup.
run_live_spire_ca_rotation() {
  rotation_dir="$lab_dir/ca-rotation"
  mkdir -p "$rotation_dir"
  chmod 0711 "$rotation_dir"
  for generation in old new; do
    install -d -m 0700 -o 2201 -g 2201 "$rotation_dir/$generation-server"
    install -d -m 0700 -o 2202 -g 2202 "$rotation_dir/$generation-client"
  done

  old_server_snapshot="$rotation_dir/old-server"
  old_client_snapshot="$rotation_dir/old-client"
  setpriv --reuid 2201 --regid 2201 --clear-groups env PYTHONPATH="$worker_root/src" \
    python "$worker_root/scripts/check_live_spire_ca_rotation.py" snapshot \
    --socket "$agent_socket" --spiffe-id spiffe://example.org/ns/production/sa/adae-inbound-server \
    --output-dir "$old_server_snapshot" > "$lab_dir/logs/old-server-snapshot.json"
  setpriv --reuid 2202 --regid 2202 --clear-groups env PYTHONPATH="$worker_root/src" \
    python "$worker_root/scripts/check_live_spire_ca_rotation.py" snapshot \
    --socket "$agent_socket" --spiffe-id spiffe://example.org/ns/production/sa/adae-outbound-client \
    --output-dir "$old_client_snapshot" > "$lab_dir/logs/old-client-snapshot.json"

  control="$lab_dir/rotation-control"
  mkdir -m 0700 "$control"
  local jwt_snapshot="$rotation_dir/jwt-snapshot.json"
  (umask 077
   setpriv --reuid 2202 --regid 2202 --clear-groups env PYTHONPATH="$worker_root/src" \
     python "$worker_root/scripts/live_spire_signed_soak.py" "$agent_socket" > "$jwt_snapshot")
  PYTHONPATH="$worker_root/src:$worker_root/tests" timeout 180 python "$worker_root/scripts/check_live_spire_durable_revocation.py" \
    --server-snapshot "$old_server_snapshot" --client-snapshot "$old_client_snapshot" \
    --rotation-control "$control" --jwt-snapshot "$jwt_snapshot" --json-out "$rotation_dir/traffic.json" > "$lab_dir/logs/traffic.log" &
  traffic_pid=$!
  for _ in $(seq 1 200); do
    [[ -f "$control/running" ]] && break
    kill -0 "$traffic_pid" || { cat "$lab_dir/logs/traffic.log" >&2; return 1; }
    sleep 0.1
  done
  test -f "$control/running" || return 1

  subject_key_id() {
    openssl x509 -in "$1" -noout -ext subjectKeyIdentifier |
      tail -1 | tr -d ' :\r\n' | tr '[:upper:]' '[:lower:]'
  }

  old_upstream_skid="$(subject_key_id "$lab_dir/conf/server/upstream-ca.crt")"
  # The disk UpstreamAuthority plugin reloads the CA pair on each CSR. Replace
  # both files while no CSR is in flight, then prepare/activate a local CA signed
  # by the new upstream before tainting and revoking the old upstream authority.
  openssl ecparam -name prime256v1 -genkey -noout \
    -out "$lab_dir/conf/server/upstream-ca.key.new"
  openssl req -new -x509 -key "$lab_dir/conf/server/upstream-ca.key.new" -sha256 -days 3650 \
    -subj "/CN=ADAE disposable SPIRE rotated upstream CA" \
    -addext "basicConstraints=critical,CA:true" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out "$lab_dir/conf/server/upstream-ca.crt.new"
  chmod 0600 "$lab_dir/conf/server/upstream-ca.key.new"
  mv "$lab_dir/conf/server/upstream-ca.key.new" "$lab_dir/conf/server/upstream-ca.key"
  mv "$lab_dir/conf/server/upstream-ca.crt.new" "$lab_dir/conf/server/upstream-ca.crt"
  new_upstream_skid="$(subject_key_id "$lab_dir/conf/server/upstream-ca.crt")"
  if [[ "$new_upstream_skid" == "$old_upstream_skid" ]]; then
    echo "Rotated upstream CA did not change its subject key ID." >&2
    return 1
  fi

  prepare_output="$("$spire_dir/bin/spire-server" localauthority x509 prepare \
    -socketPath "$server_socket" -output json)"
  printf '%s\n' "$prepare_output" > "$rotation_dir/local-authority-prepare.json"
  prepared_authority="$(printf '%s' "$prepare_output" |
    python -c 'import json,sys; print(json.load(sys.stdin)["prepared_authority"]["authority_id"])')"
  prepared_upstream_skid="$(printf '%s' "$prepare_output" |
    python -c 'import json,sys; print(json.load(sys.stdin)["prepared_authority"]["upstream_authority_subject_key_id"])')"
  if [[ "$prepared_upstream_skid" != "$new_upstream_skid" ]]; then
    echo "Prepared local authority was not signed by the new upstream CA." >&2
    return 1
  fi

  "$spire_dir/bin/spire-server" localauthority x509 activate \
    -socketPath "$server_socket" -authorityID "$prepared_authority" -output json \
    > "$rotation_dir/local-authority-activate.json"
  "$spire_dir/bin/spire-server" upstreamauthority taint \
    -socketPath "$server_socket" -subjectKeyID "$old_upstream_skid" -output json \
    > "$rotation_dir/upstream-authority-taint.json"
  "$spire_dir/bin/spire-server" bundle show -socketPath "$server_socket" -format pem \
    > "$rotation_dir/overlap-bundle.pem"
  overlap_root_count="$(grep -c -- '-----BEGIN CERTIFICATE-----' "$rotation_dir/overlap-bundle.pem")"
  if [[ "$overlap_root_count" -lt 2 ]]; then
    echo "SPIRE did not publish an old/new upstream trust overlap." >&2
    return 1
  fi
  touch "$control/activated"
  wait "$traffic_pid" || { cat "$lab_dir/logs/traffic.log" >&2; return 1; }
  traffic_pid=""
  "$spire_dir/bin/spire-server" upstreamauthority revoke \
    -socketPath "$server_socket" -subjectKeyID "$old_upstream_skid" -output json \
    > "$rotation_dir/upstream-authority-revoke.json"
  "$spire_dir/bin/spire-server" bundle show -socketPath "$server_socket" -format pem \
    > "$rotation_dir/post-prune-bundle.pem"
  post_prune_root_count="$(grep -c -- '-----BEGIN CERTIFICATE-----' "$rotation_dir/post-prune-bundle.pem")"
  if [[ "$post_prune_root_count" -ne 1 ]]; then
    echo "SPIRE did not prune the old upstream root (roots=$post_prune_root_count)." >&2
    return 1
  fi
  post_prune_skid="$(subject_key_id "$rotation_dir/post-prune-bundle.pem")"
  if [[ "$post_prune_skid" != "$new_upstream_skid" ]]; then
    echo "Post-prune bundle does not contain the new upstream root." >&2
    return 1
  fi

  # Rebootstrap the node on the new-only bundle. Workload registrations are
  # explicitly re-parented to the new attested agent identity below.
  kill "$agent_pid" 2>/dev/null || true
  wait "$agent_pid" 2>/dev/null || true
  agent_pid=""
  rm -rf "$lab_dir/agent-data"
  mkdir -p "$lab_dir/agent-data"
  rm -f "$agent_socket"
  cp "$rotation_dir/post-prune-bundle.pem" "$lab_dir/conf/agent/bootstrap-bundle.pem.new"
  mv "$lab_dir/conf/agent/bootstrap-bundle.pem.new" "$lab_dir/conf/agent/bootstrap-bundle.pem"
  join_token="$("$spire_dir/bin/spire-server" token generate \
    -socketPath "$server_socket" -spiffeID spiffe://example.org/adae-lab-agent |
    awk '/Token:/ {print $2}')"
  test -n "$join_token"
  "$spire_dir/bin/spire-agent" run -config "$lab_dir/conf/agent/agent.conf" \
    -joinToken "$join_token" > "$lab_dir/logs/agent-after-rotation.log" 2>&1 &
  agent_pid=$!
  unset join_token

  agent_ready=0
  for _ in $(seq 1 160); do
    if "$spire_dir/bin/spire-agent" healthcheck -socketPath "$agent_socket" >/dev/null 2>&1; then
      agent_ready=1
      break
    fi
    if ! kill -0 "$agent_pid" 2>/dev/null; then
      cat "$lab_dir/logs/agent-after-rotation.log" >&2
      return 1
    fi
    sleep 0.25
  done
  if [[ "$agent_ready" -ne 1 ]]; then
    cat "$lab_dir/logs/agent-after-rotation.log" >&2
    echo "SPIRE agent did not re-attest after CA rotation." >&2
    return 1
  fi

  new_parent_id="$(sed -n 's/.*Node attestation was successful.*spiffe_id="\([^"]*\)".*/\1/p' \
    "$lab_dir/logs/agent-after-rotation.log" | tail -1)"
  test -n "$new_parent_id"
  if [[ "$new_parent_id" == "$parent_id" ]]; then
    echo "Agent rebootstrap reused the old node identity; expected a new attestation." >&2
    return 1
  fi
  "$spire_dir/bin/spire-server" entry update -socketPath "$server_socket" \
    -entryID "$server_entry_id" -parentID "$new_parent_id" \
    -spiffeID spiffe://example.org/ns/production/sa/adae-inbound-server \
    -selector unix:uid:2201 -dns localhost -x509SVIDTTL 900 -output json \
    > "$rotation_dir/server-entry-reparent.json"
  "$spire_dir/bin/spire-server" entry update -socketPath "$server_socket" \
    -entryID "$client_entry_id" -parentID "$new_parent_id" \
    -spiffeID spiffe://example.org/ns/production/sa/adae-outbound-client \
    -selector unix:uid:2202 -x509SVIDTTL 900 -jwtSVIDTTL 900 -output json \
    > "$rotation_dir/client-entry-reparent.json"

  # Wait until both re-parented workload selectors have a fresh SPIRE-issued
  # SVID and bundle. A Workload API response without the selected identity is a
  # fail-closed response, so retry a new subscription rather than reusing old
  # credentials or treating the agent's own SVID as the application SVID.
  wait_for_workload_snapshot() {
    local uid="$1" workload_id="$2" output_dir="$3" label="$4"
    local attempt=0 last_error="$rotation_dir/${label}-snapshot-last-error.log"
    while [[ "$attempt" -lt 40 ]]; do
      attempt=$((attempt + 1))
      if setpriv --reuid "$uid" --regid "$uid" --clear-groups env PYTHONPATH="$worker_root/src" \
        python "$worker_root/scripts/check_live_spire_ca_rotation.py" snapshot \
          --socket "$agent_socket" --spiffe-id "$workload_id" --output-dir "$output_dir" \
          > "$lab_dir/logs/${label}-snapshot.json" 2> "$last_error"; then
        return 0
      fi
      sleep 0.25
    done
    echo "SPIRE did not issue a fresh SVID to UID $uid ($workload_id) after node re-attestation." >&2
    cat "$last_error" >&2 || true
    return 1
  }
  wait_for_workload_snapshot 2201 spiffe://example.org/ns/production/sa/adae-inbound-server \
    "$rotation_dir/new-server" server
  wait_for_workload_snapshot 2202 spiffe://example.org/ns/production/sa/adae-outbound-client \
    "$rotation_dir/new-client" client

  # Freshly attested X.509-SVIDs must now complete independent mutual TLS.
  ADAE_SPIFFE_WORKLOAD_API_SOCKET="$agent_socket" PYTHONPATH="$worker_root/src" \
    python "$worker_root/scripts/check_live_spire_outbound.py" --project-root "$worker_root" \
      --socket "$agent_socket" --server-name localhost --timeout 35 --worker-timeout 25 \
      --result-dir "$rotation_dir/fresh-independent-workloads" \
      --report-file "$rotation_dir/fresh-mtls-report.json"
  PYTHONPATH="$worker_root/src" python "$worker_root/scripts/check_live_spire_ca_rotation.py" probe \
    --old-server-dir "$old_server_snapshot" --old-client-dir "$old_client_snapshot" \
    --new-server-dir "$rotation_dir/new-server" --new-client-dir "$rotation_dir/new-client" \
    --server-spiffe-id spiffe://example.org/ns/production/sa/adae-inbound-server \
    --client-spiffe-id spiffe://example.org/ns/production/sa/adae-outbound-client \
    --report-file "$rotation_dir/handshake-probes.json" \
    > "$rotation_dir/handshake-probes.stdout.json"

  python - "$rotation_dir" "$old_upstream_skid" "$new_upstream_skid" \
    "$prepared_authority" "$parent_id" "$new_parent_id" \
    "$overlap_root_count" "$post_prune_root_count" <<'PY'
import json
import sys
from pathlib import Path

rotation_dir, old_skid, new_skid, authority_id, old_parent, new_parent, overlap_count, pruned_count = sys.argv[1:]
root = Path(rotation_dir)
probe = json.loads((root / "handshake-probes.json").read_text(encoding="utf-8"))
fresh = json.loads((root / "fresh-mtls-report.json").read_text(encoding="utf-8"))
old_server = json.loads((root / "old-server" / "snapshot.json").read_text(encoding="utf-8"))
old_client = json.loads((root / "old-client" / "snapshot.json").read_text(encoding="utf-8"))
new_server = json.loads((root / "new-server" / "snapshot.json").read_text(encoding="utf-8"))
new_client = json.loads((root / "new-client" / "snapshot.json").read_text(encoding="utf-8"))
if probe.get("status") != "passed" or fresh.get("status") != "passed":
    raise SystemExit("live CA-rotation mTLS checks did not all pass")
if old_skid == new_skid or old_parent == new_parent:
    raise SystemExit("CA or agent node identity did not rotate")
if len(new_client.get("trust_roots", [])) != 1 or new_client["trust_roots"][0]["subject_key_id"] != new_skid:
    raise SystemExit("new Workload API snapshot does not contain only the new upstream root")
if new_server["trust_roots"] != new_client["trust_roots"]:
    raise SystemExit("new server/client snapshots disagree on the Workload API trust bundle")
if new_server["leaf"]["serial_number"] == old_server["leaf"]["serial_number"]:
    raise SystemExit("server SVID leaf serial did not change after CA rotation")
if new_client["leaf"]["serial_number"] == old_client["leaf"]["serial_number"]:
    raise SystemExit("client SVID leaf serial did not change after CA rotation")
report = {
    "schema_version": "adae.live-spire-ca-rotation.evidence.v1",
    "status": "passed",
    "upstream_authority": {
        "old_subject_key_id": old_skid,
        "new_subject_key_id": new_skid,
        "new_local_authority_id": authority_id,
        "old_authority_tainted": True,
        "old_authority_revoked": True,
        "overlap_trust_root_count": int(overlap_count),
        "post_prune_trust_root_count": int(pruned_count),
    },
    "agent_rebootstrap": {
        "old_parent_spiffe_id": old_parent,
        "new_parent_spiffe_id": new_parent,
        "new_node_attestation_observed": True,
        "server_and_client_entries_reparented": True,
    },
    "old_workloads": {"server": old_server, "client": old_client},
    "new_workloads": {"server": new_server, "client": new_client},
    "fresh_mutual_tls": fresh,
    "post_prune_handshake_probes": probe,
    "limitations": {
        "workload_api_crl_count": new_server.get("workload_api_crl_count", 0),
        "crl_publication_or_crl_revocation_tested": False,
        "customer_trust_domain_used": False,
    },
}
report["postgres_mtls_traffic"] = json.loads((root / "traffic.json").read_text())
(root / "ca-rotation-evidence.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, sort_keys=True, indent=2))
PY

  # Re-run the Go cross-layer verifier with fresh SPIRE credentials after rotation.
  go_port_after="$(python - <<'PY'
import socket
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
)"
  rotation_go_ready="$rotation_dir/new-server/go-server-ready.json"
  rotation_go_server_report="$rotation_dir/new-server/go-server-report.json"
  rotation_go_client_report="$rotation_dir/new-client/go-client-report.json"
  setpriv --reuid 2201 --regid 2201 --clear-groups \
    "$lab_dir/adae-spire-cross-layer" --mode server --socket "$agent_socket" \
    --repo-root "$worker_root" --port "$go_port_after" --ready-file "$rotation_go_ready" \
    --report-file "$rotation_go_server_report" > "$lab_dir/logs/go-server-after-rotation.log" 2>&1 &
  go_server_pid=$!
  for _ in $(seq 1 160); do
    if [[ -s "$rotation_go_ready" ]]; then break; fi
    if ! kill -0 "$go_server_pid" 2>/dev/null; then cat "$lab_dir/logs/go-server-after-rotation.log" >&2; return 1; fi
    sleep 0.25
  done
  if [[ ! -s "$rotation_go_ready" ]]; then
    cat "$lab_dir/logs/go-server-after-rotation.log" >&2
    echo "Go cross-layer server did not become ready after CA rotation." >&2
    return 1
  fi
  setpriv --reuid 2202 --regid 2202 --clear-groups \
    "$lab_dir/adae-spire-cross-layer" --mode client --socket "$agent_socket" \
    --repo-root "$worker_root" --port "$go_port_after" --report-file "$rotation_go_client_report"
  kill "$go_server_pid" 2>/dev/null || true
  wait "$go_server_pid" 2>/dev/null || true
  go_server_pid=""
}
