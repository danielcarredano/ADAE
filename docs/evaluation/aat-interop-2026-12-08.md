# ADAE × Tenuo AAT -02 property-level interoperability evaluation

**Evaluation date:** 2026-12-08  
**Evaluation status:** Experimental, property-level comparison
**ADAE profile evaluated:** `adae-delegation/1` plus the experimental `adae-argument-constraints/1` companion profile

## Scope and reproducibility

The source suite is Tenuo's pinned `draft-niyikiza-oauth-attenuating-agent-tokens-02` vector corpus.

- Tenuo repository revision: `c15cf5f1d4bc2a3f149e2052c4401efa58d5bfac`
- Vector count: 229
- Expected suite SHA-256: `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:1d2b9e3323aa83c2bd7c9118db6ac06f06588cc4e11a3f8068c7d8764e888d6b -->

- ADAE evaluation commit: `87d985d77627d5a946165f3ad400de3aa3a919cd938f50504f801da1438bfc2b`
- AAT adapter source SHA-256: `a9e4a6ca427048791c962133a48ba45ad868ca867660b1673ce64ed00175483e`
- Runtime: Python 3.11.2; cryptography 51.0.1

Run the comparison from the ADAE repository root:

~~~bash
python tools/aat_interop/run.py \
  --suite ../tenuo/tests/vectors/aat-jws-vectors.json \
  --out-dir docs/evaluation/results/aat-interop-run
~~~

The result file is accepted by Tenuo's `compare_results.py` comparator. The comparator reports no missing vector IDs; both the adapter and comparator exit with status 1 due to the two profile differences below.

## Results

| Classification | Count |
|---|---:|
| Total pinned AAT vectors | 229 |
| Explicitly mapped and evaluated | 154 |
| Agreements | 152 |
| Profile differences | 2 |
| Explicit skips | 75 |
| Mapped coverage | 67.25% |
| Missing vector IDs | 0 |

The 49 base-profile mappings exercise selected delegation envelope, issuer, audience, hop, chain and attenuation properties. A further 105 vectors are mapped through the signed argument-constraint companion verifier. For those argument cases, the adapter manually translates each decoded AAT `authorization_details.tools` map and its request arguments into freshly signed synthetic ADAE delegation and companion envelopes. ADAE's base delegation chain is verified independently before its terminal argument predicates and child attenuation are evaluated.

This adapter does **not** pass AAT compact JWS bytes to ADAE. It does not claim to verify AAT JOSE serialization, AAT token claims outside the mapped property, AAT proof-of-possession JWTs, nonce semantics or replay-cache behavior. It is a comparative evaluation of explicitly translated properties, not wire-format interoperability or AAT conformance.

## The two profile differences

1. **`J.27.1` — unknown non-critical claims.** AAT accepts the additional claim tested by this vector. ADAE `adae-delegation/1` deliberately uses a closed payload schema and rejects unknown members. This remains a documented strict-profile difference.
2. **`J.27.6` — optional JWK members.** AAT accepts the optional JWK members in this vector. ADAE's v1 signing-key JWK profile requires exactly `kty`, `crv`, `kid`, and `x`. This remains a documented strict-profile difference.

These differences were not relaxed merely to make the comparator green.

## Explicit skips

| Reason | Count |
|---|---:|
| AAT proof-of-possession JWT, nonce or replay-cache behavior | 30 |
| Combined AAT PoP/HTA and raw JSON/JCS lexical or duplicate-member behavior | 6 |
| Raw JSON/JCS lexical parsing, duplicate-member handling, malformed extraction or unsupported property translation | 6 |
| AAT JOSE/JWS serialization and header processing | 17 |
| Raw JSON/JCS parsing and numeric-lexeme behavior | 4 |
| Exponent notation in raw AAT JSON (including J.24.5) | 1 |
| No semantically faithful ADAE v1 mapping defined | 11 |
| **Total skips** | **75** |

J.24.5 is now explicitly skipped because the property being tested is exponent notation in the original serialized AAT JSON (`2e0`). This adapter receives decoded objects and therefore cannot distinguish that wire spelling from an equivalent numeric value. It must not claim to test raw-token lexical behavior.

The J.21.22 and J.21.23 cases use the same ordered two-anchor evaluator. J.21.22 is the negative control: the root names the primary issuer but is signed by the secondary key, so neither issuer/key pair accepts it. J.21.23 is the positive control: the root names and is signed by the secondary anchor; the first pair rejects and the second pair accepts. The adapter tests each issuer/key pair separately and does not change ADAE's one-expected-root-per-verifier-call trust contract.

<!-- /coderabbit-ai-generated:v1 -->

## Separate experimental application-constraint profile

The additional `adae-argument-constraints/1` profile is specified in [the protocol profile](../protocol-profile-adae-argument-constraints-v1.md), with its JSON Schema at [`schemas/adae-argument-constraints-v1.schema.json`](../../schemas/adae-argument-constraints-v1.schema.json) and deterministic offline vectors at [`conformance/argument-constraints-v1/vectors.json`](../../conformance/argument-constraints-v1/vectors.json).

The profile preserves the closed `adae-delegation/1` payload. A signed companion envelope binds to each complete signed delegation envelope and to its preceding companion. The reference implementation verifies signatures and child attenuation, then checks the exact invocation arguments at the MCP authorization boundary. It remains opt-in via the server-side `ADAE_REQUIRE_ARGUMENT_CONSTRAINTS` setting; omission preserves legacy behavior by default, while enabling the flag requires a valid companion chain.

The offline profile runner reports 7/7 expected outcomes in its published vector corpus; this is a corpus result, not a claim that every possible profile behavior is covered. Passing those vectors or this AAT property comparison is not IETF standardization, certification, independent third-party review, or production security assurance.
