# ADAE × AAT property-level interoperability adapter

This adapter evaluates selected properties from Tenuo's public 229-case AAT JWS vector suite against ADAE's independent `adae-delegation/1` verifier.

It follows the property-level approach documented in Tenuo's `ietf/vectors/INTEROP.md`. It **does not** parse AAT compact JWS tokens as ADAE tokens, implement the AAT draft, or claim full interoperability. Each mapped vector ID creates a synthetic ADAE envelope that exercises the corresponding shared security property. Vectors without a defensible ADAE v1 equivalent are reported as `SKIP` with a reason.

## Run

Clone Tenuo alongside the ADAE checkout, install ADAE and its test extra, then run:

```bash
python -m pip install -e '.[test]'
python tools/aat_interop/run.py \
  --suite ../tenuo/tests/vectors/aat-jws-vectors.json \
  --out-dir build/aat-interop
python ../tenuo/ietf/vectors/compare_results.py \
  build/aat-interop/results.json \
  --suite ../tenuo/tests/vectors/aat-jws-vectors.json \
  --json
```

The runner pins the expected suite size at 229 and records the exact suite SHA-256, AAT specification revision, Tenuo checkout revision, ADAE verifier source revision, evaluation commit, mapped IDs, observed reasons, skipped IDs, and mismatches.

## Mapping policy

- `AGREE`: ADAE's observed `PERMIT`/`DENY` matches the AAT vector's expected verdict on the mapped property.
- `MISMATCH`: the mapped ADAE property yields a different verdict. Review whether this is an implementation bug, a translation flaw, or an intentional profile difference.
- `SKIP`: there is no faithful ADAE v1 property mapping in this adapter. A skip is not a pass.

AAT Section 8 step numbers are not reported because the ADAE envelope is a different token format. The Tenuo comparison script still compares verdicts, but same-step statistics are not meaningful for this property-level run.

## Current scope and known profile differences

The mapped set covers root trust/issuer handling, signature integrity, parent-key authorization, exact parent-digest linkage, contiguous hop/depth limits, temporal attenuation, audience/action attenuation, duplicate identifiers, and selected structural/JWK validation properties.

The current ADAE envelope does not define AAT's JOSE headers, `authorization_details`, general-purpose nested argument-constraint algebra (`all`, `any`, `one_of`, `range`, `contains`, `subset`, etc.), or AAT PoP JWT `hta` processing. Those cases are skipped unless a separate integration-level mapping is added.

Some mapped differences are intentional or profile-level: ADAE v1 uses a closed payload/JWK field set, forbids principal cycles/self-delegation, and its root verifier currently takes a global `expected_root_issuer` alongside a root-key map rather than binding an issuer separately to each root key. Do not silently change the normative profile based on a mismatch; first decide whether the profile boundary is desired and document it.

All keys and identities in the fixtures are deterministic synthetic test data. The adapter performs no network calls, live SPIRE operations, customer database access, or external side effects.
