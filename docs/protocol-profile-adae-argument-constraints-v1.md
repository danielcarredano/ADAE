# ADAE Signed Argument Constraints v1

**Profile identifier:** `adae-argument-constraints/1`  
**Status:** Experimental, additive companion profile  
**Base delegation profile:** `adae-delegation/1`  
**Interoperability reference:** Tenuo AAT draft `draft-niyikiza-oauth-attenuating-agent-tokens-02`

This profile adds signed, attenuable constraints over application action arguments without changing the signed payload or closed schema of `adae-delegation/1`. It is deliberately a companion chain: deployments that do not enable this profile retain their existing v1 behavior.

The implementation is an ADAE-specific profile informed by the AAT -02 constraint model. It is **not** a claim that ADAE accepts AAT JWTs, that the two wire formats are interchangeable, or that every AAT token feature is implemented.

## 1. Data model

A request may carry `argument_constraints_chain`, an ordered JSON array with exactly one signed companion envelope for every delegation envelope. Both chains are root-first and have identical lengths (1–16).

Each companion envelope has exactly two members:

- `payload`: the signed profile payload below.
- `signature`: canonical, unpadded base64url encoding of an Ed25519 signature over RFC 8785 JCS bytes of `payload`.

The payload has exactly these members:

| Member | Meaning |
|---|---|
| `version` | Must be `adae-argument-constraints/1`. |
| `delegation_id` | Exact `id` of the corresponding `adae-delegation/1` payload. |
| `delegation_digest` | Lowercase SHA-256 hex digest of the **complete signed delegation envelope**, including its signature. |
| `parent_digest` | Null for hop 0; otherwise SHA-256 over the complete preceding signed companion envelope. |
| `hop` | Zero-based hop index, equal to the corresponding delegation hop. |
| `issuer` | Must equal the issuer of the corresponding delegation envelope. |
| `issuer_key_id` | Must equal the issuer key ID of the corresponding delegation envelope. |
| `tools` | Map from exact ADAE action/tool name to an argument-constraint map. |

The root companion is verified with the same tenant-scoped trusted root key used to verify the root delegation. Companion hop *i > 0* is verified with the delegatee signing key in delegation hop *i-1*. Its issuer and key ID must match the issuer and key ID of delegation hop *i*. The base delegation chain must be independently verified before this profile verifier is called.

The complete envelope digest, rather than a payload-only digest, binds each sidecar to the exact signed delegation. The sidecar parent digest separately prevents reordering, splicing, and substitution within the companion chain.

## 2. Action and argument mapping

At authorization time, ADAE selects the `tools` entry whose key exactly equals the verified MCP request's `action` string. The request's JSON `parameters` object is evaluated as that tool's argument object. A missing tool entry is denied. An empty tool map authorizes no action names.

An argument map associates argument names with constraints. An empty argument map is the AAT-compatible wildcard form: it admits any arguments for that tool. A `*` entry must contain only a `wildcard` constraint and admits otherwise unnamed arguments. Without an empty map or `*`, unknown argument names are denied.

A named argument is required unless its top-level constraint has `"optional": true`. Optionality controls omission only; a supplied value must still satisfy the constraint.

## 3. Constraint operators

ADAE supports these operators:

| Type | Evaluation |
|---|---|
| `wildcard` | Admit any JSON value. |
| `exact` | RFC 8785 canonical JSON equality with a scalar `value` (string, number, boolean, or null). |
| `one_of` | Value equals one member of the non-empty `values` array. |
| `not_one_of` | Value equals none of the `excluded` array members. |
| `contains` | Argument is an array containing every member of `required`. |
| `subset` | Argument is an array whose every member occurs in `allowed`. |
| `range` | Argument is numeric (not boolean) and satisfies optional `min` / `max` bounds. Both bounds may be absent. Inclusivity defaults to true. |
| `all` | Every nested constraint must match the same argument value. |
| `any` | At least one nested constraint must match the same argument value. |

Constraint objects reject unknown members and unknown operator names. `optional` is legal only on a top-level named argument-map entry; it is not legal inside `all` or `any`, or on `*`. `one_of.values`, `all.constraints`, and `any.constraints` must be non-empty arrays. A range's inclusivity flag may appear only when its corresponding bound is present. Nested constraint depth is limited to 32. JSON values are validated using ADAE's JCS canonicalization boundary.

## 4. Attenuation

For each child companion, the verifier checks that it cannot broaden the parent companion:

1. A child may retain only tool names present in the parent.
2. A child may not add named arguments unless the parent admits unnamed arguments through an empty map or `*`.
3. A required parent argument remains required. A child may omit a parent argument only when the parent marked it optional.
4. A child may not turn a required parent argument into an optional one.
5. If a child omits an optional parent argument, it may not keep a wildcard that would re-admit that argument.
6. A child may not add `*` unless the parent already admitted wildcard arguments.
7. For constraints on the same named argument, only the profile's defined typed subsumption relationships are accepted. A parent wildcard (`*`) is the broadest predicate: a child may replace it with any validated constraint on a named argument because that narrows the unconditional parent match, subject to the map's required/optional presence rules. A child may carry `*` only when the parent already admits wildcard arguments. This exception does not let a child wildcard broaden a non-wildcard parent; unsupported cross-type conversions between non-wildcard predicates are rejected rather than guessed.

The implemented typed relationships follow the corresponding AAT -02 constraint subsumption table: exact-to-exact, exact-to-one_of, exact-to-range, one_of-to-one_of, range-to-range, contains-to-contains, subset-to-subset, not_one_of-to-not_one_of, all-to-all, and any-to-any. For all-to-all, every parent clause must be covered by at least one child clause. For any-to-any, every child clause must be subsumed by at least one parent clause. A child exact value must satisfy its parent's one_of or range. A child one_of set must be a subset of the parent set. A child range must be within its parent interval, respecting open and closed bounds. A child contains rule must require at least the parent's required values. A child subset rule must admit no values outside the parent's allowed set. A child not_one_of rule must exclude at least the values excluded by its parent. Any unlisted cross-type conversion is denied rather than inferred.

## 5. Authorization and evidence behavior

The concrete MCP authorization backend verifies the delegation chain first, then verifies the companion chain and checks the actual request parameters before proof validation, revocation reservation, or action consumption. Invalid signatures, broken hop bindings, non-attenuating child maps, unrecognized tools, and argument violations are denied before the durable action reservation.

The optional constructor setting `require_argument_constraints` (production environment setting `ADAE_REQUIRE_ARGUMENT_CONSTRAINTS`) is server-controlled:

- Default `false`: preserves compatibility with existing deployments and allows legacy requests with no companion chain. A supplied chain is still fully verified.
- `true`: every authorization must include a valid companion chain; omission is denied with `argument_constraints_profile_required`.

Custom MCP authorization backends must explicitly expose `supports_argument_constraints = True` before the MCP adapter will forward a supplied companion chain to them. A missing or false capability marker fails closed before the backend is called. This is a host-code capability declaration, not cryptographic proof that the backend is correct; operators must review and test the backend implementation.

For an accepted action, the backend's durable verification record stores the signed companion chain as a canonical JCS JSON text string (`argument_constraints_chain_jcs`), the per-hop envelope digests, the aggregate chain digest, and the profile identifier. The text representation preserves the exact JSON data model, including strings containing U+0000, while remaining representable in PostgreSQL JSONB; readers parse the inner JSON text and verify it against the recorded digests. The aggregate sidecar digest is also included in the authorization bundle digest and decision evidence digest, and the receipt commits to the actual constraints used for the decision. The MCP decision response exposes an `evidence_digest`, not the envelope contents or per-hop digests. A rejected chain produces a denial decision but does not create an accepted-action verification record or receipt.

This profile does not replace the delegatee proof-of-possession, HTTP request signature, replay control, live revocation freshness, or network/application identity binding checks. Those controls remain independent and must also pass.

## 6. Bounds and implementation API

- Maximum companion chain length: 16 envelopes.
- Maximum canonical companion-chain size: 256 KiB.
- Maximum canonical invocation-argument object: 64 KiB.
- Maximum nested constraint depth: 32.
- Raw JSON duplicate-member detection and AAT lexical-number admissibility checks are not provided by this parsed-object companion API; integrations that need them must enforce them at the raw request parsing boundary.
- Signature: Ed25519 over JCS(payload).
- Schema: `schemas/adae-argument-constraints-v1.schema.json`.
- Python API: `sign_argument_constraints`, `argument_constraints_digest`, and `verify_argument_constraints_chain` from `ada_ledger.argument_constraints`.

The standalone verifier requires the caller to verify the matching `adae-delegation/1` chain first. The production backend enforces this order. Schema validity alone is never authorization.

## 7. Interoperability limitations

This profile covers argument constraint evaluation and attenuation only. It does not implement AAT JWT/JOSE serialization, AAT PoP JWT typing or nonce/replay handling, AAT trust-anchor lists with multiple independent issuers in a single verifier call, or the remaining AAT claims model. Those cases must continue to be marked unsupported in an AAT comparison until separately implemented and independently tested.
