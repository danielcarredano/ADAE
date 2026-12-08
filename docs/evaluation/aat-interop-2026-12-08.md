# ADAE × Tenuo AAT -02 property-level interoperability evaluation

**Evaluation date:** 2026-12-08  
**Evaluation status:** Experimental, property-level comparison
**ADAE profile evaluated:** `adae-delegation/1` plus the experimental `adae-argument-constraints/1` companion profile

## Scope and reproducibility

The source suite is Tenuo's pinned `draft-niyikiza-oauth-attenuating-agent-tokens-02` vector corpus.

- Tenuo repository revision: `c15cf5f1d4bc2a3f149e2052c4401efa58d5bfac`
- Vector count: 229
- Expected suite SHA-256: `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`
- ADAE evaluation commit: `e9b98d7c9b6e7bf7638375415bb00d6bbbcb1a194e200a8bccaa58d6af61cd97`
- AAT adapter source SHA-256: `c309e305d3ed020e006f12316356b406896bfe9bd6de3e0d40899a76832b7d4c`
- Runtime: Python 3.11.18; cryptography 51.0.1

Run the comparison from the ADAE repository root:

~~~bash
python tools/aat_interop/run.py \
  --suite ../tenuo/tests/vectors/aat-jws-vectors.json \
  --out-dir docs/evaluation/results/aat-interop-run
~~~

The result file is accepted by Tenuo's `compare_results.py` comparator. The comparator reports no missing vector IDs; its nonzero exit is due to the two profile differences below.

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
| Multiple trust anchors with different issuers in one verifier call | 1 |
| No semantically faithful ADAE v1 mapping defined | 11 |
| **Total skips** | **75** |

The multiple-trust-anchor case remains skipped because ADAE's current verifier call accepts one expected root issuer. Mapping a key from another issuer into the first issuer's trust set would test a misconfigured trust store, not equivalent behavior.

## Separate experimental application-constraint profile

The additional `adae-argument-constraints/1` profile is specified in [the protocol profile](../protocol-profile-adae-argument-constraints-v1.md), with its JSON Schema at [`schemas/adae-argument-constraints-v1.schema.json`](../../schemas/adae-argument-constraints-v1.schema.json) and deterministic offline vectors at [`conformance/argument-constraints-v1/vectors.json`](../../conformance/argument-constraints-v1/vectors.json).

The profile preserves the closed `adae-delegation/1` payload. A signed companion envelope binds to each complete signed delegation envelope and to its preceding companion. The reference implementation verifies signatures and child attenuation, then checks the exact invocation arguments at the MCP authorization boundary. It remains opt-in via the server-side `ADAE_REQUIRE_ARGUMENT_CONSTRAINTS` setting; omission preserves legacy behavior by default, while enabling the flag requires a valid companion chain.

The offline profile runner reports 7/7 expected outcomes. Passing those vectors or this AAT property comparison is not IETF standardization, certification, independent third-party review, or production security assurance.
