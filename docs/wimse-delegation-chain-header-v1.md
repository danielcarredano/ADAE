# WIMSE-Delegation-Chain header parsing (experimental)

Status: experimental. ADAE is alpha and has no independent audit.

Module: `src/ada_ledger/wimse_delegation_chain.py`. Tests: `tests/test_wimse_delegation_chain.py`.

## Source

The parser follows section 2.3 of draft-ezell-wimse-delegation-interop-profile-01:
https://www.ietf.org/archive/id/draft-ezell-wimse-delegation-interop-profile-01.txt

That document is an individual Internet-Draft. The WIMSE working group has not adopted it. It can change or expire. This module covers only the step 1 syntax checks of the draft validation order.

## What is supported

The field value is unpadded base64url. It decodes to a strict UTF-8 JSON array. Each element is a compact JWS string (RFC 7515). Element 0 is the root token.

| Check | Result on failure |
|---|---|
| The field is missing | 400 `invalid_delegation_chain` |
| The field appears more than once (names match case-insensitively) | 400 `invalid_delegation_chain` |
| The field value is longer than 16,384 bytes | 431 `header_too_large` |
| The value is not canonical unpadded base64url | 400 `invalid_delegation_chain` |
| The decoded bytes are not strict UTF-8 JSON, or hold a duplicate member name | 400 `invalid_delegation_chain` |
| The JSON is not an array, or is an empty array | 400 `invalid_delegation_chain` |
| An entry is not a string, or repeats an earlier entry | 400 `invalid_delegation_chain` |
| An entry is not a compact JWS with three non-empty base64url parts | 400 `invalid_delegation_chain` |
| A JWS header or payload is not a strict UTF-8 JSON object, or holds a duplicate member name | 400 `invalid_delegation_chain` |
| A JWS header has no `alg`, uses `alg` none, or sets `b64` to anything but true | 400 `invalid_delegation_chain` |

The checks run in the order of the table. The first failure wins. So a duplicate field is reported before an oversize value. Any unexpected input fails closed.

Leading and trailing spaces and tabs are not part of the field value (RFC 9110). They are removed before the size check. A server that joins repeated fields with a comma produces a value that is not base64url. That value is rejected.

Each rejection raises `WimseDelegationChainError`. It carries `status`, `reason_code` and `type_urn`. `problem_details()` returns an RFC 9457 object with `reason_code` and `outcome_class`. A caller can add a `correlation_id`.

`parse_wimse_delegation_chain` takes a list of `(name, value)` pairs or a mapping. A mapping value can be a list of values. A plain dict with one value per name cannot show a repeated field. Callers should pass the raw pairs when their server keeps them.

`encode_wimse_delegation_chain` builds a field value from compact JWS strings. It keeps the order it is given.

## What is not supported

- DPoP is not supported. The parser does not read `Authorization: DPoP` or the `DPoP` proof. It does not check leaf equality, `htm`, `htu`, `ath` or `cnf.jkt` (draft step 2). `ParsedDelegationChain.leaf` keeps the exact leaf string for a later comparison.
- JWS signatures are not verified. The parser does not check `par_hash`, `sub`, lifetimes, trust roots, `aud`, depth, redelegation or attenuation (draft step 3).
- Request authorization, revocation and the single-use grant state machine are not covered (draft steps 4 to 6).
- `Idempotency-Key` and `action_id` are not checked.
- ADAE `adae-delegation/1` envelopes are not accepted in this header. They are JSON objects signed over RFC 8785 JCS bytes of the payload. A compact JWS is signed over its JWS Signing Input. The signatures are not interchangeable. `ada_ledger.delegation.verify_delegation_chain` cannot verify these JWS elements. A JSON object entry is rejected as a non-string entry.
- RFC 8785 JCS checks inside JWS payloads (asor-04 strict-canonical mode) are not applied.
- No HTTP server or MCP host in ADAE calls this parser yet.

## Relation to the ContextForge example

Draft PR #78 has an `X-ADAE-Delegation` header parser in `examples/contextforge_plugin/adae_tool_gate.py`. This module started from its base64url and fail-closed logic. It differs in four ways. The header name is `WIMSE-Delegation-Chain`. Entries are compact JWS strings. The limit is 16,384 bytes with status 431. Repeated fields and repeated entries are rejected.

## Conformance rows

| Draft row | Test |
|---|---|
| NEG-15 empty chain | `test_neg15_empty_array_is_400` |
| NEG-16 duplicate header | `test_neg16_*` |
| NEG-17 bad encoding or duplicate key | `test_neg17_*` |
| NEG-18 header over 16,384 bytes | `test_neg18_*` |
| Positive parse | `test_valid_two_token_chain_parses_in_order` and `test_value_of_exactly_16384_bytes_is_not_rejected_for_size` |

These tests check syntax only. A pass here does not mean ADAE meets the draft.
