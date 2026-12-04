#!/usr/bin/env bash
# Linux; local Docker daemon, Python with .[test]. Only disposable local sockets.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
mode=${1:-after-commit}
case "$mode" in after-commit|during-commit|split-brain) ;; *) echo "Expected after-commit, during-commit or split-brain" >&2; exit 2 ;; esac
lab=$(mktemp -d)
tag="adae-failover-${lab##*.}"
primary="$tag-p"; standby="$tag-s"
image=postgres:17@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9
cleanup() {
  docker rm -fv "$standby" "$primary" >/dev/null 2>&1 || :
  docker volume rm "$tag" >/dev/null 2>&1 || :
  # Forced shutdown can leave sockets owned by the container UID on any node.
  for socket_dir in "$lab"/{primary,standby,rejoined}; do
    if [[ -d $socket_dir ]]; then
      if [[ -S $socket_dir/.s.PGSQL.5432 || -e $socket_dir/.s.PGSQL.5432.lock ]]; then
        docker run --rm --network none -v "$socket_dir:/s" --entrypoint sh "$image" \
          -c 'rm -f /s/.s.PGSQL.5432 /s/.s.PGSQL.5432.lock' >/dev/null
      fi
      rmdir "$socket_dir"
    fi
  done
  rmdir "$lab"
}
trap cleanup EXIT
mkdir "$lab"/{primary,standby}
docker run -d --name "$primary" --network none -v "$lab/primary:/var/run/postgresql" \
  -e POSTGRES_HOST_AUTH_METHOD=trust "$image" >/dev/null
for ((i=0;i<90;i++)); do
  if [[ $(docker exec "$primary" cat /proc/1/comm) == postgres ]] && docker exec "$primary" pg_isready -q; then break; fi
  sleep 1
done
docker volume create "$tag" >/dev/null
docker run --rm --network none -v "$tag:/var/lib/postgresql/data" -v "$lab/primary:/up" \
  "$image" bash -ec 'chown postgres /var/lib/postgresql/data; exec gosu postgres pg_basebackup -d "host=/up user=postgres application_name=adae_standby" -D /var/lib/postgresql/data -R -X stream' >&2
docker run -d --name "$standby" --network none -v "$tag:/var/lib/postgresql/data" \
  -v "$lab/primary:/up" -v "$lab/standby:/var/run/postgresql" "$image" >/dev/null
sql() { docker exec "$primary" psql -U postgres -XAtqc "$1"; }
sql "ALTER SYSTEM SET synchronous_standby_names='adae_standby'"
sql "ALTER SYSTEM SET synchronous_commit='remote_apply'"
sql 'SELECT pg_reload_conf()' >/dev/null
for ((i=0;i<60;i++)); do
  if [[ $(sql "SELECT sync_state FROM pg_stat_replication WHERE application_name='adae_standby' AND state='streaming'") == sync ]]; then break; fi
  sleep 1
done
[[ $(sql 'SHOW synchronous_commit') == remote_apply && $(sql 'SELECT sync_state FROM pg_stat_replication') == sync ]]
PYTHONPATH=tests:src ADA_TEST_BASE_DATABASE_URL="postgresql://postgres@localhost/postgres?host=$lab/primary" \
  timeout 90 "${PYTHON:-python3}" proof/failover/measure.py "$primary" "$lab/standby" "$mode"
