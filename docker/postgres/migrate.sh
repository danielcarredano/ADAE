#!/bin/sh
# Apply the ADAE baseline snapshot, then every migration in filename order, exactly once each.
# Used by the `migrate` service in docker-compose.yml. Requires PGHOST/PGUSER/PGPASSWORD/PGDATABASE.
set -eu

ROOT="${ADAE_ROOT:-/adae}"
PSQL="psql -X -q -v ON_ERROR_STOP=1"
export PGOPTIONS="${PGOPTIONS:-} -c client_min_messages=warning"

$PSQL -c "CREATE SCHEMA IF NOT EXISTS adae_quickstart;
          CREATE TABLE IF NOT EXISTS adae_quickstart.applied (
            name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());"

apply() {
  name="$1"; file="$2"
  sum="$(sha256sum "$file" | cut -d' ' -f1)"
  seen="$($PSQL -tA -c "SELECT sha256 FROM adae_quickstart.applied WHERE name = '$name'")"
  if [ -n "$seen" ]; then
    if [ "$seen" != "$sum" ]; then
      echo "ERROR: $name changed after it was applied (recorded $seen, now $sum)" >&2
      exit 1
    fi
    echo "skip   $name"
    return
  fi
  echo "apply  $name"
  record="INSERT INTO adae_quickstart.applied(name, sha256) VALUES ('$name', '$sum')"
  case "$name" in
    migrations/20261203044000_v4_attested_receipts.sql)
      # This published file owns a transaction when run standalone. Keep its
      # original bytes and checksum; in Quickstart, psql owns the transaction.
      if [ "$(head -n 1 "$file")" != 'BEGIN;' ] || [ "$(tail -n 1 "$file")" != 'COMMIT;' ]; then
        echo "ERROR: unexpected transaction wrapper in $name" >&2
        exit 1
      fi
      # Capture the body before invoking psql so a read/filter error cannot
      # result in a successful tracking insert with missing migration SQL.
      # Older runners could commit these triggers before recording the file.
      # Reinstall the same definitions on retry in that untracked state.
      body="$(sed '1d;$d;s/^CREATE TRIGGER /CREATE OR REPLACE TRIGGER /' "$file")"
      $PSQL --single-transaction -c "$body" -c "$record"
      ;;
    *)
      $PSQL --single-transaction -f "$file" -c "$record"
      ;;
  esac
}

apply baseline/adae_public_schema_snapshot.sql "$ROOT/database/baselines/adae_public_schema_snapshot.sql"
for f in $(ls "$ROOT"/migrations/*.sql | sort); do
  apply "migrations/$(basename "$f")" "$f"
done

$PSQL -tA -c "SELECT 'ADAE schema ready: ' || count(*) || ' ada_* tables' FROM pg_tables WHERE schemaname='public' AND tablename LIKE 'ada\_%'"
