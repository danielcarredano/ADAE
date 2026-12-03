#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$ROOT/compose.security-eval.yml"
cd "$ROOT"

command -v docker >/dev/null 2>&1 || {
  echo "Docker Engine is required for the self-hosted evaluation." >&2
  exit 2
}
docker compose version >/dev/null 2>&1 || {
  echo "Docker Compose v2 or later is required." >&2
  exit 2
}

umask 077
# Reports are reproducible per run: never mix a prior success with a failed rerun.
rm -rf "$ROOT/build/security-engineer-eval"
mkdir -p "$ROOT/build/security-engineer-eval"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
if [[ "$HOST_UID" -eq 0 ]]; then
  # Never run the evaluator as root, even when the host wrapper is invoked by root.
  export ADAE_EVAL_UID=10001
  export ADAE_EVAL_GID=10001
  chown -R 10001:10001 "$ROOT/build/security-engineer-eval"
else
  export ADAE_EVAL_UID="$HOST_UID"
  export ADAE_EVAL_GID="$HOST_GID"
fi
export ADAE_GIT_COMMIT="$(git rev-parse HEAD 2>/dev/null || printf 'unknown')"
export ADAE_EVAL_POSTGRES_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

cleanup() {
  docker compose -f "$COMPOSE_FILE" --profile evaluate down --volumes --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "Starting isolated ADAE security-engineer evaluation (PostgreSQL data is ephemeral)."
docker compose -f "$COMPOSE_FILE" --profile evaluate up \
  --build \
  --abort-on-container-exit \
  --exit-code-from evaluator
