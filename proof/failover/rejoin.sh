#!/usr/bin/env bash
# Called only for disposable containers created by run.sh. Never reuse a divergent data directory.
set -euo pipefail
old=$1
socket=$2
[[ $old == adae-failover-*-p && $(docker inspect -f '{{.State.Status}}' "$old") == exited ]]
image=$(docker inspect -f '{{.Image}}' "$old")
docker rm -v "$old" >/dev/null
mkdir "${socket%/*}/rejoined"
docker run -d --network none --name "$old" -v "$socket:/up" \
  -v "${socket%/*}/rejoined:/var/run/postgresql" --entrypoint bash "$image" -ec '
    chown postgres "$PGDATA"
    gosu postgres pg_basebackup --checkpoint=fast -d "host=/up user=postgres application_name=rejoined" -D "$PGDATA" -R -X stream
    exec docker-entrypoint.sh postgres
  ' >/dev/null
