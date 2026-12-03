#!/usr/bin/env bash
# Requires Docker, git, bash and make; only setup needs internet.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
sha=$(git rev-parse HEAD)
git diff --quiet HEAD || { echo "Commit tracked edits first: pack tests git archive HEAD." >&2; exit 1; }
out="${PROOF_OUT:-$PWD/build/proof-pack}"
mkdir -p "$out"
scratch=$(mktemp -d)
db="adae-proof-${scratch##*.}"
vol="$db-socket"
img="adae-proof:$sha"
cleanup() {
  docker rm -fv "$db" >/dev/null 2>&1 || :
  docker volume rm "$vol" >/dev/null 2>&1 || :
  rm -d "$scratch"
}
trap cleanup EXIT
start=$SECONDS
git archive "$sha" | docker build --network "${PROOF_BUILD_NETWORK:-default}" -t "$img" -f proof/Dockerfile - >&2
pg=postgres:17@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9
# No database socket, input mounts, or credentials go into the verifier.
offline_result=$(docker run --rm --network none "$img" python proof/measure.py --offline)
docker volume create "$vol" >/dev/null
docker run -d --name "$db" --network none --mount "source=$vol,target=/var/run/postgresql" -e POSTGRES_HOST_AUTH_METHOD=trust "$pg" >/dev/null
for ((i=0;i<60;i++)); do
  if docker exec "$db" pg_isready -q && [[ $(docker exec "$db" cat /proc/1/comm) == postgres ]]; then break; fi
  sleep 1
done
docker run --rm --network none --mount "source=$vol,target=/var/run/postgresql" \
  -e ADA_TEST_DATABASE_URL='postgresql://postgres@localhost/postgres?user=postgres&host=/var/run/postgresql' \
  -e "OFFLINE_RESULT=$offline_result" -e "ADAE_SHA=$sha" -e "SETUP_SECONDS=$((SECONDS-start))" \
  -i "$img" python proof/measure.py > "$scratch/result.json" || status=$?
if [[ -s "$scratch/result.json" ]]; then
  python3 proof/render.py "$scratch/result.json" "$out"
fi
rm -f "$scratch/result.json"
exit "${status:-0}"
