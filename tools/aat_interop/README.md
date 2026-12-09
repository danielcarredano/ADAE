# ADAE × AAT property-level interoperability adapter

This adapter evaluates selected properties from Tenuo's public 229-case AAT JWS vector suite against ADAE's independent `adae-delegation/1` verifier.

It follows the property-level approach documented in Tenuo's `ietf/vectors/INTEROP.md`. It **does not** parse AAT compact JWS tokens as ADAE tokens, implement the AAT draft, or claim full interoperability. Each mapped vector ID creates a synthetic ADAE envelope that exercises the corresponding shared security property. Vectors without a defensible ADAE v1 equivalent are reported as `SKIP` with a reason.

## Run

Clone Tenuo alongside the ADAE checkout, install ADAE and its test extra, then run:

```bash
python -m pip install -e '.[test]'
set +e
python tools/aat_interop/run.py \
  --suite ../tenuo/tests/vectors/aat-jws-vectors.json \
  --out-dir build/aat-interop
adapter_status=$?
set -e
if [ "$adapter_status" -gt 1 ]; then
  exit "$adapter_status"
fi
set +e
python ../tenuo/ietf/vectors/compare_results.py \
  build/aat-interop/results.json \
  --suite ../tenuo/tests/vectors/aat-jws-vectors.json \
  --json
comparator_status=$?
set -e
if [ "$comparator_status" -gt 1 ]; then
  exit "$comparator_status"
fi
if [ "$adapter_status" -eq 1 ] || [ "$comparator_status" -eq 1 ]; then
  exit 1
fi
```

The runner pins the expected suite size at 229 and records the exact suite SHA-256, AAT specification revision, Tenuo checkout revision, ADAE verifier source revision, evaluation commit, mapped IDs, observed reasons, skipped IDs, and mismatches.

## Mapping policy

- `AGREE`: ADAE's observed `PERMIT`/`DENY` matches the AAT vector's expected verdict on the mapped property.
- `MISMATCH`: the mapped ADAE property yields a different verdict. Review whether this is an implementation bug, a translation flaw, or an intentional profile difference.
- `SKIP`: there is no faithful ADAE v1 property mapping in this adapter. A skip is not a pass.

AAT Section 8 step numbers are not reported because the ADAE envelope is a different token format. The Tenuo comparison script still compares verdicts, but same-step statistics are not meaningful for this property-level run.

## Current scope and known profile differences

The mapped set covers root trust/issuer handling, signature integrity, parent-key authorization, exact parent-digest linkage, contiguous hop/depth limits, temporal attenuation, audience/action attenuation, duplicate identifiers, and selected structural/JWK validation properties.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:50c426c7fe048a581a13a4f000de47996385ff14b9d0b6595e9425fc99b1922d -->

The experimental signed companion profile maps selected argument constraint cases. AAT JOSE/JWS, proof of possession, nonce, replay, and raw serialization behaviors remain outside the mapped scope. J.21.22 checks a root against each original issuer/key pair separately; the overall result is PERMIT if either call accepts.

The adapter and comparator return exit status 1 for the documented verdict differences. Translation and adapter errors fail the run instead of being counted as verifier denials.

<!-- /coderabbit-ai-generated:v1 -->

All keys and identities in the fixtures are deterministic synthetic test data. The adapter performs no network calls, live SPIRE operations, customer database access, or external side effects.
