# ADAE delegation reason codes and draft-ezell-wimse-delegation-interop-profile-01

Status: informative. This page and `wimse-ezell-01-mapping.json` map ADAE delegation reason codes to the error table in [draft-ezell-wimse-delegation-interop-profile-01](https://www.ietf.org/archive/id/draft-ezell-wimse-delegation-interop-profile-01.txt) Section 3.6 Table 3.

The draft is an individual Internet-Draft. The WIMSE working group has not adopted it. It can change or expire.

ADAE is alpha software. It has one maintainer and no independent audit. This mapping is not a conformance claim. ADAE does not implement the draft wire format, DPoP, or the draft error responses.

## What changed in ADAE

`DelegationChainError` now carries two attributes.

- `code` is a fine-grained machine-readable reason code.
- `category` is the coarse code from profile Section 8. Consumers that read Section 8 codes can keep using `category`.

The error message text is unchanged. Every check runs in the same order as before. Every accept or reject decision is unchanged. The first blocking check of every published vector is unchanged.

Five coarse codes are split.

| Section 8 code (`category`) | Fine codes (`code`) |
|---|---|
| `outside_validity` | `validity_window_empty`, `not_yet_valid`, `expired` |
| `attenuation_violation` | `audience_widened`, `actions_widened`, `resources_widened`, `validity_widened`, `hop_ceiling_widened`, `call_ceiling_widened`, `spend_ceiling_widened`, `currency_changed` |
| `not_authorized` | `hop_exceeds_max_hops`, `audience_not_authorized`, `action_not_authorized`, `resource_not_authorized` |
| `field_invalid` | `field_invalid_identity`, `field_invalid_currency`, `field_invalid_set`, `field_duplicate_value`, `field_invalid_integer` |
| `signature_invalid` | `signature_encoding_invalid`, `signature_verification_failed` |

Every other Section 8 code is its own fine code. The registry is `ada_ledger.delegation.REASON_CODE_CATEGORIES`.

The split codes are evaluated in the order listed inside each former check. For example the validity check tests an empty window first, then not yet valid, then expired.

## Mapping file

`wimse-ezell-01-mapping.json` has one row per fine code. Each row gives the draft reason code, HTTP status, error URN, outcome class and retry policy from Table 3. The `invalid_issuer` rows differ on retry as described below. The `mapping` field says how well the row fits.

- `clean`: the ADAE condition is the draft condition for that code.
- `partial`: the draft code is the nearest one. Scope, encoding or boundary differ. The row note says how.
- `none`: the draft defines no code. `principal_cycle` and `validity_window_empty` are in this group.

Summary: 15 clean rows, 18 partial rows and 2 rows with no draft code.

A test checks that every code the verifier can emit has a row. It also checks that each row agrees with Table 3.

## Author clarifications pending -02

The draft author answered questions about -01 in correspondence on 2026-12-22. The -01 text is unchanged. The `author_clarifications` block in the JSON file records each answer as "author clarified, pending -02".

- `invalid_issuer`: Table 3 says retry Re-auth. Re-authentication does not repair a broken issuer binding. A new validly issued chain is required. Every `invalid_issuer` row now uses retry `New chain`. The -01 value is kept in `draft_01_retry`.
- Unknown constraint key: 400 `unsupported_constraint` applies in translation mode and to a key the PEP does not implement at all. 403 `scope_widened` applies when a native child adds a constraint the parent did not authorize.
- Status data: Section 3.5 is normative. Malformed or missing or future-dated status data gives 503 `status_unknown`. NEG-12a means stale only and gives 503 `revocation_stale`.
- `sub` mismatch across hops: this is a chain-integrity fault and not a grant replay. -02 may add a dedicated 403 code. ADAE has no per-hop `sub`. It pins the root principal with `expected_root_issuer`.

## Precedence difference

The draft says the first failing check in a fixed six-step order decides the response. ADAE keeps its own order. No draft-order mode is added. So a request with more than one fault can get a different code from ADAE than from a draft implementation.

- ADAE checks the request (audience, action, resource) at each hop. It does this before that hop's attenuation checks and before later hops are verified. The draft checks the request against the leaf in step 4 after all chain checks in step 3. Example: a widened child plus an out-of-scope request gives `action_not_authorized` in ADAE. The draft gives `scope_widened`.
- ADAE verifies the delegatee proof of possession after chain verification. The draft checks DPoP in step 2 before the chain. ADAE does not implement DPoP.
- ADAE parses and checks each envelope in turn. The draft finishes all syntax checks in step 1 before any binding check. A malformed later hop can be reported after an earlier hop's binding fault in ADAE.
- The per-check sidecar `src/adae_conformance/delegation_chain_v1_checks.json` does not prescribe an order.

Rows with `precedence_differs: true` are the codes these cases affect.

## Not covered

- The Go verifier in `interop/go` still returns the coarse Section 8 prefixes. Its prefixes match `category`. It also emits Go-only input codes such as `payload_malformed` and `request_malformed`. They are not in this mapping.
- The SQL acceptance path keeps its own codes.
- Revocation, freshness and execution lifecycle codes are not mapped here.
- The draft 401 challenge header, Problem Details bodies and correlation ids are not produced.
- The reference conformance target still returns the generic `delegation_rejected`. Profile Section 8 says verifiers should not reveal the failing check to an unauthenticated caller.
