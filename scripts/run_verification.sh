#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -z "${ADA_TEST_DATABASE_URL:-}" ]]; then
  echo "ERROR: ADA_TEST_DATABASE_URL must point to a disposable PostgreSQL database." >&2
  echo "The PostgreSQL integration fixture applies migrations and creates test data." >&2
  exit 2
fi

PYTHON_BIN="${PYTHON_BIN:-python}"
PYTHON_DIR="$(dirname "$(command -v "$PYTHON_BIN" 2>/dev/null || printf '%s' "$PYTHON_BIN")")"
RUFF_BIN="${RUFF_BIN:-}"
if [[ -z "$RUFF_BIN" && -x "$PYTHON_DIR/ruff" ]]; then
  RUFF_BIN="$PYTHON_DIR/ruff"
elif [[ -z "$RUFF_BIN" ]]; then
  RUFF_BIN="$(command -v ruff || true)"
fi
if [[ -z "$RUFF_BIN" ]]; then
  echo "ERROR: Ruff is required; install it or set RUFF_BIN." >&2
  exit 2
fi
REPETITIONS="${ADAE_BENCHMARK_REPETITIONS:-3}"
if ! [[ "$REPETITIONS" =~ ^[1-9][0-9]*$ ]] || (( REPETITIONS > 100 )); then
  echo "ERROR: ADAE_BENCHMARK_REPETITIONS must be an integer from 1 to 100." >&2
  exit 2
fi

TARGET="${ADAE_BENCHMARK_TARGET:-ada_ledger.conformance_reference:reference_target}"
LABEL="${ADAE_BENCHMARK_LABEL:-ADAE reference verifier}"
VERSION="${ADAE_BENCHMARK_VERSION:-0.20.0}"
REGION="${ADAE_BENCHMARK_REGION:-local-unspecified}"
ENVIRONMENT="${ADAE_BENCHMARK_ENVIRONMENT:-caller-supplied-disposable-test-environment}"
REPORT_DIR="${ADAE_REPORT_DIR:-build/verification}"
mkdir -p "$REPORT_DIR"

printf '%s\n' '== Static checks =='
"$PYTHON_BIN" -m compileall -q src tests scripts
"$RUFF_BIN" check .

printf '%s\n' '== Python and PostgreSQL test suite =='
"$PYTHON_BIN" -m pytest -q

profiles=(spiffe-jwt-svid delegation-chain cross-layer-binding revocation-freshness revocation-event revocation-request revocation-epoch-chain)
common=(--target "$TARGET" --target-label "$LABEL" --target-version "$VERSION" --region "$REGION" --environment "$ENVIRONMENT")

for profile in "${profiles[@]}"; do
  printf '== Warm-up: %s ==\n' "$profile"
  PYTHONPATH=src "$PYTHON_BIN" -m adae_conformance.runner --profile "$profile" "${common[@]}" >/dev/null
done

for run in $(seq 1 "$REPETITIONS"); do
  for profile in "${profiles[@]}"; do
    printf '== %s run %s/%s ==\n' "$profile" "$run" "$REPETITIONS"
    PYTHONPATH=src "$PYTHON_BIN" -m adae_conformance.runner \
      --profile "$profile" "${common[@]}" \
      --json-out "$REPORT_DIR/${profile}-run-${run}.json" \
      --junit-out "$REPORT_DIR/${profile}-run-${run}.xml"
  done
done

"$PYTHON_BIN" scripts/summarize_conformance_benchmarks.py "$REPORT_DIR" \
  --out "$REPORT_DIR/benchmark-summary.json"
printf 'Verification artifacts: %s\n' "$REPORT_DIR"
