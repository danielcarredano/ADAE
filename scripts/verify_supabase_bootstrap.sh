#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -z "${ADAE_BOOTSTRAP_DATABASE_URL:-}" ]]; then
  echo "ERROR: ADAE_BOOTSTRAP_DATABASE_URL must target an empty, disposable local PostgreSQL database." >&2
  exit 2
fi

host="$(python - "$ADAE_BOOTSTRAP_DATABASE_URL" <<'PY'
import sys
from urllib.parse import urlsplit
parts=urlsplit(sys.argv[1])
if parts.scheme not in {"postgres", "postgresql"} or parts.hostname not in {"localhost", "127.0.0.1", "::1"}:
    raise SystemExit("ERROR: bootstrap verifier is local-only; remote database hosts are rejected")
print(parts.hostname)
PY
)"
: "$host"

PSQL_BIN="${PSQL_BIN:-psql}"
if ! command -v "$PSQL_BIN" >/dev/null 2>&1; then
  echo "ERROR: psql is required." >&2
  exit 2
fi

query="SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'"
existing="$($PSQL_BIN "$ADAE_BOOTSTRAP_DATABASE_URL" -X -v ON_ERROR_STOP=1 -Atc "$query")"
if [[ "$existing" != "0" ]]; then
  echo "ERROR: bootstrap database must be empty; found $existing public tables." >&2
  exit 2
fi

"$PSQL_BIN" "$ADAE_BOOTSTRAP_DATABASE_URL" -X -v ON_ERROR_STOP=1 -f tests/supabase_bootstrap_prelude.sql
"$PSQL_BIN" "$ADAE_BOOTSTRAP_DATABASE_URL" -X -v ON_ERROR_STOP=1 -f database/baselines/adae_public_schema_snapshot.sql

for migration in migrations/*.sql; do
  printf 'Applying %s\n' "$(basename "$migration")"
  "$PSQL_BIN" "$ADAE_BOOTSTRAP_DATABASE_URL" -X -v ON_ERROR_STOP=1 -f "$migration"
done

"$PSQL_BIN" "$ADAE_BOOTSTRAP_DATABASE_URL" -X -v ON_ERROR_STOP=1 -f tests/supabase_bootstrap_security_checks.sql
printf '%s\n' 'ADAE Supabase bootstrap verification passed.'
