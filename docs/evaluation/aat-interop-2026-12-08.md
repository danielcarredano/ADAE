# ADAE × Tenuo AAT interoperability evaluation

**Evaluation date:** 2026-12-08  
**ADAE profile:** `adae-delegation/1`, package `0.21.2a1`  
**AAT specification:** `draft-niyikiza-oauth-attenuating-agent-tokens-02` (individual Internet-Draft)  
**Tenuo repository revision:** `c15cf5f1d4bc2a3f149e2052c4401efa58d5bfac`  
**AAT vector suite:** 229 cases, SHA-256 `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`  
**ADAE verifier source baseline:** `55ab0254814939a57966aab7566a859345de94b56be3c1a2b7e75623d569ff3b`  
**Adapter/evaluation commit:** `d485b1e1422c61cf11f327d0fb3428346bdd94cb26148c127bb062c5ae6a910e`  
**Runtime:** Python 3.11.18, cryptography 51.0.1

## Executive result

This is a **property-level comparison**, not an AAT/JWS implementation and not a claim of full interoperability. The adapter translates only properties that ADAE v1 can express faithfully into synthetic ADAE delegation envelopes. AAT JWS compact tokens are not passed to the ADAE verifier.

| Measure | Result |
|---|---:|
| AAT vectors in pinned suite | 229 |
| Explicit ADAE property mappings | 48 (20.96%) |
| Matching mapped decisions | 46 |
| Profile-level decision differences | 2 |
| Explicitly skipped cases | 181 |
| Missing/unreported cases | 0 |

Tenuo's `compare_results.py` independently produced the same verdict counts and suite hash. The two differences below are documented profile differences, not being presented as implementation bugs or silently “fixed” to imitate AAT.

## Decision differences

| AAT vector | AAT expected | ADAE observed | Explanation |
|---|---|---|---|
| `J.27.1` — unrecognized claims | PERMIT | DENY | AAT ignores unrecognized claims. ADAE v1 uses a closed payload field set and rejects unknown members. |
| `J.27.6` — holder JWK optional members | PERMIT | DENY | AAT accepts optional JWK members. ADAE v1 requires exactly `kty`, `crv`, `kid`, and `x`. |

These are normative compatibility choices. Any future change should be considered as a protocol-profile revision with explicit security and extension-processing rules, not a test-only workaround.

## Skipped coverage

| Reason category | Cases |
|---|---:|
| AAT nested argument-constraint algebra (`all`, `any`, `one_of`, `range`, `contains`, `subset`, optional/wildcard semantics) | 104 |
| AAT PoP JWT, nonce, and replay-cache processing | 37 |
| Other AAT JOSE/JWS serialization and header processing | 17 |
| No faithful ADAE v1 mapping currently defined | 18 |
| Raw JSON/JCS parsing and numeric-lexeme behavior not exercised by ADAE's parsed-envelope API | 4 |
| Multiple trust anchors with distinct issuer bindings (ADAE verifier accepts one `expected_root_issuer` per call) | 1 |
| **Total skipped** | **181** |

A skipped vector is not a pass. In particular, the 104 argument-constraint cases identify a substantial feature difference: ADAE's current delegation profile carries action/resource/audience sets and ceilings, not AAT's general nested tool-argument constraint language. The PoP/nonce cases require a separate request-path adapter; this run only exercises delegation-envelope properties.

## Properties exercised

The 48 mapped vectors cover valid root authorization, duplicate identifiers, parent-authorized child signatures, issuer continuity, audience/action attenuation, hop continuity and depth ceilings, exact signed-parent digest binding, validity-window attenuation, signature integrity, root trust configuration, and selected public-JWK/structural validation. Each mapped vector uses deterministic synthetic Ed25519 keys and a generated ADAE chain, and is verified by the repository's `verify_delegation_chain` implementation.

`J.10.c` isolates a terminal parent: the root ceiling is 2, the intermediate delegation ceiling is 1, and the grandchild attempts to raise its own ceiling to 2. ADAE rejects specifically with `child increases parent hop ceiling`.

`J.27.3` is a positive control for same-holder-key derivation: the child uses the exact parent-authorized signing key but delegates to a different principal. ADAE accepts it. This isolates key reuse from principal-cycle/self-delegation behavior.

`J.21.22` is explicitly skipped rather than forced into a misleading mismatch. The AAT vector tests a trust-anchor collection in which each key is associated with its own issuer. ADAE's current API takes one `expected_root_issuer` per verification call, so the two profiles cannot be compared fairly on that case through this API.

## Reproduction

From the ADAE repository root, clone Tenuo alongside it and run:

```bash
git clone https://github.com/tenuo-ai/tenuo.git ../tenuo
python -m pip install -e '.[test]'
python tools/aat_interop/run.py \
  --suite ../tenuo/tests/vectors/aat-jws-vectors.json \
  --out-dir build/aat-interop
python ../tenuo/ietf/vectors/compare_results.py \
  build/aat-interop/results.json \
  --suite ../tenuo/tests/vectors/aat-jws-vectors.json \
  --json
```

The runner pins both the 229-vector count and exact suite SHA-256. It writes `results.json` in Tenuo's accepted comparison format, a per-vector `cases.json`, and a provenance-rich `report.json`.

## ADAE regression validation for this branch

- ADAE CI lint scope: passed (`ruff check src tests conformance scripts tools`).
- Python compilation scope: passed (`python -m compileall -q src tests conformance scripts tools`).
- Full Python suite with a fresh disposable PostgreSQL 17 database: **697 passed, 19 skipped**.
- New adapter unit tests: **11 passed**, included in the full suite.

The skipped Python tests are existing environment-conditional tests; no live customer identity provider, production SPIRE deployment, customer database, signing keys, or external side effects were used in this AAT evaluation.

## Scope and interpretation

This report is a reproducible comparison against the pinned AAT -02 vector corpus. It is not an IETF conformance result, IETF endorsement, WIMSE working-group adoption, SPIFFE/SPIRE endorsement, independent security audit, certification, or proof of production readiness. It is a first property-level interoperability artifact intended to make similarities, differences, and unsupported areas inspectable by other implementers.
