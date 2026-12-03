# ADAE Cross-Layer Binding Profile v1 (`adae-cross-layer-binding/1`)

**Status:** Draft. Library function implemented in `src/ada_ledger/binding.py` (`verify_cross_layer_binding`) with unit tests in `tests/test_binding.py`. **Not yet wired into the MCP / enterprise request path** (see [`threat-model.md`](threat-model.md), residual risks).
**Schema:** [`schemas/cross-layer-binding-v1.schema.json`](../schemas/cross-layer-binding-v1.schema.json)

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in BCP 14 (RFC 2119, RFC 8174).

## Purpose

An agent request reaches a service through two separately authenticated layers:

- the **network layer**: the immediate mTLS peer, identified by its SPIFFE ID, plus a JWT-SVID for that same workload; and
- the **application layer**: an `adae-delegation/1` chain ([`protocol-profile-adae-delegation-v1.md`](protocol-profile-adae-delegation-v1.md)) naming the principal on whose behalf the request is made.

These identities often differ (a gateway relays for many agents). This profile binds them explicitly, so that a workload cannot present an application principal it is not authorized to carry, and so that the binding is recorded as evidence.

## Inputs (all from trusted sources)

| Input | Source requirement |
|---|---|
| `transport_peer_spiffe_id` | MUST come from the live, authenticated TLS connection's peer certificate URI SAN, never from an HTTP header or request claim. |
| `transport_connection_id` | MUST identify that live connection (for example a TLS exporter value or the server's connection ID). |
| `verified_svid` | MUST be the result of `verify_jwt_svid` against an authenticated SPIFFE trust bundle for the expected trust domain. |
| `expected_svid_audience` | This service's own SVID audience. |
| `delegation_chain`, `trusted_root_keys`, `expected_root_issuer` | As in the delegation profile §6. |
| `application_audience`, `action`, `resource` | The request being authorized. |
| `relay_policy`, `relay_policy_id`, `relay_policy_version` | Server-side policy mapping each SPIFFE ID to the set of application principals it may carry. MUST be loaded from trusted configuration, never from the request. |

## Verification

A verifier MUST reject unless all of the following hold:

1. The JWT-SVID has not expired.
2. `transport_peer_spiffe_id` is a valid SPIFFE ID and equals the SVID's SPIFFE ID (the token and the TLS peer are the same workload).
3. `expected_svid_audience` is in the SVID's audience.
4. The delegation chain verifies per the delegation profile for (`application_audience`, `action`, `resource`).
5. The relay policy has an explicit entry for the peer, the entry is a collection of non-empty strings, and the chain's **final delegatee** (the application principal) is in it. The application principal is derived from the verified chain and is never accepted as a separate caller-supplied value.

## Output

On success the verifier produces the binding object below and `binding_digest` = SHA-256 hex of JCS(binding object).

| Member | Meaning |
|---|---|
| `profile` | `"adae-cross-layer-binding/1"` |
| `transport_peer_spiffe_id` | Authenticated network peer |
| `application_principal` | Final delegatee of the verified chain |
| `root_principal` | Root issuer of the verified chain |
| `delegation_ids` | Verified delegation `id`s, root first |
| `delegation_chain_digest` | SHA-256 hex of JCS(complete chain array) |
| `svid_jti` | SVID `jti`, or `null` |
| `svid_audience` | SVID audience list |
| `transport_connection_id` | Connection identifier supplied by the TLS adapter |
| `relay_policy_id`, `relay_policy_version` | Policy that authorized the relay |
| `audience`, `action`, `resource` | The authorized request |
| `verified_at` | Unix seconds at verification |

The `binding_digest` SHOULD be included in the exact request body protected by the RFC 9421 HTTP Message Signature, and SHOULD be stored with the action receipt.

## Limits (honest status)

- This function does not terminate TLS or extract certificate SANs; the host's TLS adapter must supply them.
- Python object types are not an unforgeable boundary: a caller that constructs a fake `VerifiedSpiffeJwtSvid` defeats step 2. Only pass objects returned by the trusted verifier.
- The function proves that the relaying workload may carry the principal. It does not prove possession of the final `delegatee_signing_key`; see the delegation profile §7.
