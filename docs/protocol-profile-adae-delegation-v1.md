# ADAE Delegation Profile, version 1 (`adae-delegation/1`)

| | |
|---|---|
| **Status** | Draft normative specification. Version identifier `adae-delegation/1` is stable; the document text may still be clarified. |
| **Reference implementation** | `src/ada_ledger/delegation.py` (`sign_delegation`, `delegation_digest`, `verify_delegation_chain`) |
| **Schema** | [`schemas/delegation-envelope-v1.schema.json`](../schemas/delegation-envelope-v1.schema.json) (JSON Schema 2020-12) |
| **Schema/implementation check** | `python tools/check_delegation_schema.py` (run in CI) |
| **License** | Apache-2.0 |

## 1. Introduction

This profile defines a signed, multi-hop delegation format for software agents. A *root* principal delegates a bounded set of authority to a *delegatee*. That delegatee MAY re-delegate a subset of it to a further delegatee, and so on. Each delegation is a signed JSON *envelope*. A *chain* is the ordered list of envelopes from the root to the final delegatee.

The profile provides three properties:

1. **Delegator-bound signing.** Every non-root envelope is signed by the exact Ed25519 public key that its parent delegated to that issuer. A party cannot extend a chain unless it holds the private key its parent named.
2. **Exact parent binding.** Every non-root envelope commits to the complete signed parent envelope (payload and signature) by digest. Envelopes cannot be spliced between chains.
3. **Monotonic attenuation.** Every hop can only narrow audience, actions, resources, validity window, hop depth, call ceiling and spend ceiling, and cannot change currency.

Verifying a chain proves cryptographic continuity and static attenuation **only**. It does not prove that the authority is still unrevoked, that the request is fresh, that the caller is the final delegatee, or that budgets remain. Section 7 lists what a relying party MUST additionally enforce.

### 1.1 Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

- *JCS(x)* is the RFC 8785 JSON Canonicalization Scheme serialization of JSON value *x*, as UTF-8 bytes.
- *b64u(x)* is base64url encoding (RFC 4648 §5) **without padding**.
- *SHA256hex(x)* is the lowercase hexadecimal SHA-256 digest of bytes *x* (64 characters).
- *Integer* means a JSON number with no fraction and no exponent whose value is a non-negative integer. JSON `true`/`false` are never integers.
- Times are Unix epoch seconds (UTC).

### 1.2 Terminology

- **Principal**: an opaque, non-empty string naming an organization, person, agent or service (for example `org:acme`, `agent:a`). This profile does not define principal syntax; deployments SHOULD use stable URIs (for example SPIFFE IDs or `https:` URLs).
- **Root principal / root key**: the principal and Ed25519 key a relying party trusts, out of band, to originate authority.
- **Relying party / verifier**: the party evaluating a chain before acting on it.

## 2. Data model

### 2.1 Envelope

An envelope is a JSON object with **exactly** two members:

| Member | Type | Meaning |
|---|---|---|
| `payload` | object | The delegation payload (§2.2). |
| `signature` | string | b64u of the 64-byte Ed25519 signature over JCS(`payload`) (§4). |

Envelopes MUST NOT contain any other member (no `alg`, `kid`, `header`, `protected`, etc.). The algorithm is fixed by the version identifier, so there is no algorithm negotiation.

### 2.2 Payload

A payload is a JSON object with **exactly** the following 18 members. A payload with any missing or additional member is invalid.

| Member | Type | Constraint |
|---|---|---|
| `version` | string | MUST equal `"adae-delegation/1"`. |
| `id` | string | Non-empty. Identifies this delegation. MUST be unique within the chain. Issuers SHOULD use globally unique values (for example UUIDv4 or ULID). |
| `root_id` | string | Non-empty. Identifies the delegation tree. MUST be identical in every envelope of a chain. |
| `parent_digest` | string or `null` | `null` in the root envelope. Otherwise the delegation digest (§3.2) of the immediately preceding envelope: 64 lowercase hex characters. |
| `hop` | integer | Zero-based index of this envelope in the chain. |
| `issuer` | string | Non-empty. The delegating principal. |
| `issuer_key_id` | string | Non-empty. The `kid` of the key that signed this envelope. |
| `delegatee` | string | Non-empty. The principal receiving authority. MUST differ from `issuer`. |
| `audience` | array of string | Non-empty, no duplicates, each element non-empty. The services this authority may be presented to. |
| `actions` | array of string | Non-empty, no duplicates, each element non-empty. Permitted action identifiers. |
| `resources` | array of string | Non-empty, no duplicates, each element non-empty. Permitted resource identifiers. |
| `not_before` | integer | Start of validity, inclusive. |
| `expires_at` | integer | End of validity, exclusive. MUST be greater than `not_before`. |
| `max_hops` | integer | The largest `hop` index at which this authority may still be exercised (§5). |
| `max_calls` | integer | Ceiling on the number of accepted actions under this delegation. |
| `max_spend_minor` | integer | Ceiling on cumulative spend, in minor units of `currency`. |
| `currency` | string | Three uppercase ASCII letters (`^[A-Z]{3}$`), for example an ISO 4217 code. |
| `delegatee_signing_key` | object | The Ed25519 public key (§2.3) the delegatee MUST use to sign any sub-delegation. |

Array members are compared as **sets** for authorization and attenuation. Their order is still significant for signatures and digests, because JCS preserves array order. Matching of `audience`, `actions` and `resources` elements is **exact, case-sensitive string equality**. This version defines no wildcards, prefixes or patterns; a value such as `"payment:*"` is an ordinary string that matches only the identical string.

Integers MUST be in the range 0 … 2^53 − 1 (9007199254740991) so that they are exact in IEEE-754 (I-JSON, RFC 7493 §2.2). Issuers MUST NOT emit larger values. A verifier MUST reject any value that RFC 8785 cannot serialize exactly. Implementations SHOULD represent large monetary values in a smaller minor unit only when they stay within this range.

The `max_calls` and `max_spend_minor` ceilings are **signed limits, not counters**. The format carries them; enforcing them across concurrent requests is the relying party's job (§7).

### 2.3 Public keys

`delegatee_signing_key`, and every trusted root key supplied to a verifier, MUST be an RFC 8037 OKP JWK with **exactly** these members:

| Member | Value |
|---|---|
| `kty` | `"OKP"` |
| `crv` | `"Ed25519"` |
| `kid` | non-empty string |
| `x` | b64u of the 32-byte Ed25519 public key |

Any other member, including `alg`, `use`, `key_ops` and any private member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`), MUST cause rejection. (Producers that hold keys with `alg`, such as a KMS-exported JWK, MUST strip it before embedding.)

`kid` values SHOULD be opaque and SHOULD NOT reveal account identifiers or key-storage locations. Deployments SHOULD use the RFC 7638 JWK thumbprint, or a random identifier, as `kid`.

### 2.4 Chain

A chain is a JSON array of envelopes, root first. The envelope at index *i* MUST have `hop` = *i*. A verifier MUST enforce a maximum chain length. The reference default is 16 and the reference implementation refuses configured limits above 64.

## 3. Canonicalization and digests

### 3.1 Canonical form

All signatures and digests in this profile are computed over JCS (RFC 8785) bytes. Implementations MUST, before canonicalizing:

- reject JSON text with duplicate object member names;
- reject non-finite numbers and strings with unpaired surrogates;
- not apply Unicode normalization (strings are compared and signed as given).

A verifier MUST verify the signature over JCS of the payload **as received and parsed**, never over a re-serialization through a lossy or non-canonical encoder (for example a JSON library with `sort_keys`).

### 3.2 Delegation digest

The delegation digest of an envelope is:

```
delegation_digest(envelope) = SHA256hex( JCS( {"payload": payload, "signature": signature} ) )
```

It covers the signature, so a child commits to one exact signed parent. Two envelopes with the same payload but different (for example, re-randomized or re-signed) signatures have different digests.

## 4. Signatures

- Algorithm: **Ed25519** (RFC 8032, pure Ed25519, not Ed25519ph or Ed25519ctx). No other algorithm is defined for version 1.
- Signing input: JCS(`payload`).
- Encoding: `signature` = b64u(64-byte signature). Verifiers MUST reject padding, non-alphabet characters, non-canonical encodings (trailing bits that are not zero) and decoded lengths other than 64.
- The `x` member of a JWK MUST likewise be canonical b64u of exactly 32 bytes.

A signer whose key lives in an HSM or KMS MUST produce a pure Ed25519 signature over the full JCS bytes. (AWS KMS: `ED25519_SHA_512` with `MessageType=RAW`; the reference `KmsEd25519Signer` refuses messages over 4096 bytes rather than switching to Ed25519ph.)

## 5. Attenuation rules

For every envelope *C* at index *i* ≥ 1 with parent *P* at index *i* − 1, all of the following MUST hold:

| Rule | Condition |
|---|---|
| A1 Audience | set(*C*.`audience`) ⊆ set(*P*.`audience`) |
| A2 Actions | set(*C*.`actions`) ⊆ set(*P*.`actions`) |
| A3 Resources | set(*C*.`resources`) ⊆ set(*P*.`resources`) |
| A4 Validity | *C*.`not_before` ≥ *P*.`not_before` and *C*.`expires_at` ≤ *P*.`expires_at` |
| A5 Hop ceiling | *C*.`max_hops` ≤ *P*.`max_hops` |
| A6 Call ceiling | *C*.`max_calls` ≤ *P*.`max_calls` |
| A7 Spend ceiling | *C*.`max_spend_minor` ≤ *P*.`max_spend_minor` |
| A8 Currency | *C*.`currency` = *P*.`currency` |

In addition, for **every** envelope *E* at index *i* (root included):

- *i* ≤ *E*.`max_hops` (the authority is still exercisable at this depth);
- *E* authorizes the specific request: the requested audience ∈ *E*.`audience`, the requested action ∈ *E*.`actions`, and the requested resource ∈ *E*.`resources`.

Because each hop is checked against the request and against its parent, the effective authority of a chain is the intersection over all hops. Ceilings are per-delegation limits: a relying party enforcing budgets MUST count each accepted action against **every** delegation in the chain, so that sibling sub-delegations cannot together exceed an ancestor's ceiling.

## 6. Verification algorithm

Inputs, all supplied by the relying party, **never** taken from the chain or the request:

- `chain`: the received array of envelopes;
- `trusted_root_keys`: a map from `kid` to Ed25519 public JWK for the expected root principal;
- `expected_root_issuer`: the root principal;
- `expected_audience`, `required_action`, `required_resource`: the request being authorized;
- `now`: the current time;
- `max_chain_length`.

`trusted_root_keys` MUST contain only keys bound to `expected_root_issuer` (for example, loaded per tenant and per issuer from an authenticated trust-anchor registry). The reference library function does not itself scope the map by issuer; the PostgreSQL-backed path does (`PostgresLedger.resolve_delegation_root_keys`).

The verifier MUST perform the following steps and MUST reject the chain (fail closed) if any step fails. Steps are listed in the order the reference implementation performs them; an implementation MAY reorder steps that do not depend on each other, but MUST NOT evaluate attenuation or authorization over a payload whose signature it has not verified.

1. If `chain` is not a non-empty array, reject (`chain_malformed`). If its length exceeds `max_chain_length`, reject (`chain_too_long`).
2. Set `parent` = none, `parent_digest` = none, `parent_key` = none, `root_id` = none, `seen_principals` = ∅, `seen_ids` = ∅.
3. For each envelope *E* at index *i*:
   1. *E* MUST be an object with exactly `payload` and `signature`; its payload MUST have exactly the members of §2.2 (`envelope_malformed`).
   2. `version` MUST equal `adae-delegation/1` (`unsupported_version`).
   3. `id`, `root_id`, `issuer`, `issuer_key_id`, `delegatee`, `currency` MUST be non-empty strings; `currency` MUST match `^[A-Z]{3}$`; `hop` MUST be an integer equal to *i* (`field_invalid`, `hop_mismatch`).
   4. If *i* = 0:
      - `parent_digest` MUST be `null` (`parent_binding_mismatch`);
      - `issuer` MUST equal `expected_root_issuer` (`root_issuer_mismatch`);
      - `trusted_root_keys[issuer_key_id]` MUST exist and its `kid` MUST equal `issuer_key_id` (`root_key_untrusted`); this is the verification key;
      - set `root_id` = payload `root_id`; add `issuer` to `seen_principals`.
   5. If *i* ≥ 1:
      - `root_id` MUST equal the root's `root_id`, and `parent_digest` MUST equal delegation_digest(`parent` envelope) (`parent_binding_mismatch`);
      - `issuer` MUST equal `parent.delegatee` (`issuer_not_parent_delegatee`);
      - `issuer_key_id` MUST equal `parent.delegatee_signing_key.kid` (`signer_not_delegated_key`); the verification key is `parent.delegatee_signing_key` itself (the complete JWK, not a lookup by `kid`).
   6. Validate the verification key per §2.3, decode `signature` per §4, and verify the Ed25519 signature over JCS(payload). Any failure, including a payload that cannot be canonicalized, rejects (`signature_invalid`, `key_invalid`).
   7. `id` MUST NOT be in `seen_ids` (`duplicate_id`). `delegatee` MUST NOT be in `seen_principals` and MUST NOT equal `issuer` (`principal_cycle`). Add both.
   8. `audience`, `actions`, `resources` MUST be non-empty arrays of distinct non-empty strings; `not_before`, `expires_at`, `max_hops`, `max_calls`, `max_spend_minor` MUST be integers ≥ 0 (`field_invalid`).
   9. `not_before` < `expires_at` and `not_before` ≤ `now` < `expires_at` (`outside_validity`).
   10. *i* ≤ `max_hops`, and the requested audience, action and resource are members of this envelope's sets (`not_authorized`).
   11. `delegatee_signing_key` MUST be a valid public JWK per §2.3 (`key_invalid`).
   12. If *i* ≥ 1, rules A1–A8 of §5 against `parent` MUST hold (`attenuation_violation`).
   13. Set `parent` = payload, `parent_digest` = delegation_digest(*E*), `parent_key` = `delegatee_signing_key`.
4. On success, return the ordered list of verified `id` values. The final `delegatee` is the principal on whose behalf the request is made; the final `delegatee_signing_key` is that principal's key.

A verifier MUST NOT accept a prefix of a chain as authorizing a principal other than the prefix's final delegatee, and MUST NOT use any principal, key or limit from an envelope it has not verified.

### 6.1 Clock skew

The reference verifier applies no skew allowance. A relying party MAY allow a small, bounded skew (RECOMMENDED ≤ 60 seconds) on `not_before` only; it MUST NOT extend `expires_at`.

## 7. Relying-party obligations beyond chain verification

A successful §6 result is **necessary but not sufficient** to act. Before performing any side effect, a relying party MUST also:

1. **Authenticate the caller and bind it to the final delegatee.** The authenticated transport peer and/or bearer of the request MUST be bound to the final `delegatee` (and SHOULD prove possession of the final `delegatee_signing_key`, for example with an RFC 9421 signature, RFC 9449 DPoP, or an RFC 8705 certificate-bound token). Presenting a chain proves nothing about who is presenting it: chains are not secret.
2. **Check revocation** for every envelope digest in the chain, and for every key and principal it depends on, against an authenticated, fresh revocation state, in the same atomic step that accepts the action (fail closed when freshness is unknown).
3. **Prevent replay** of the request with a one-time nonce or JTI and a bounded lifetime.
4. **Enforce ceilings atomically**: count the action against every delegation in the chain under a lock or serializable transaction, and recompute delegation digests and ceilings from the verified envelopes rather than accepting them as separate request fields. The count MUST be the one total for each delegation (§7.1).
5. **Apply live policy** (tenant policy, principal capability policy) that may be stricter than the chain.
6. **Record evidence**: keep the exact chain bytes, the verification result, and the acceptance receipt as append-only evidence.

A ceiling counts accepted actions. It does not count completed ones. The reference implementation counts an action against `max_calls` when it accepts the action. This happens before any execution. An accepted action may still fail or end indeterminate. A count of accepted actions is therefore not a count of completed transactions.

### 7.1 One total per delegation

A call or spend ceiling is one total for that delegation. It is not a total for each relying party. If two relying parties keep separate counters for the same delegation, each counts from zero, and a ceiling of 3 calls admits 3 calls at each of them.

1. A relying party MUST NOT accept an action unless it holds the authoritative count for every delegation on the chain, or it has debited that count at its one holder before any side effect. A remote debit cannot share a local transaction with acceptance. It MUST therefore complete, and be confirmed by the holder, before execution starts. A crash after the debit burns the call. It does not refund it.
2. A relying party that cannot establish rule 1 MUST deny. The reference implementation reports `count_holder_not_established`. This denial is permanent for the configuration that produced it, and a caller SHOULD NOT retry it unchanged.
3. Every delegation on the chain is charged, the root included. Audiences only narrow, so the root `audience` lists every service that could charge any delegation on the chain. Narrowed children of one root therefore still share the root count. To give two services separate budgets, issue a separate root for each.
4. Each audience value MUST map to exactly one count holder: one ledger and one tenant. A relying party cannot verify this mapping from the chain alone. Operators are responsible for it, including across regions, tenants, replicas and blue/green cutovers.

**What the reference ledger checks.** It has no remote debit, so it relies on rule 1's first branch. It is configured with `count_scope`, the set of audience values whose counts it alone holds. When `count_scope` is configured, it denies any chain whose root `audience` is not inside `count_scope`. A ledger shared by several tenants can instead be configured with `tenant_count_scopes`, one scope per tenant. No audience value may appear under two tenants, and a tenant it does not list is denied. When neither is configured, it denies any root whose `audience` names more than one service, and logs a warning at startup. The check runs after signature, trust, validity and scope checks and the pre-flight revocation check, and before any durable write. The serialized revocation and epoch checks run later, inside the acceptance transaction.

**What it does not check.** It cannot detect a second ledger, region or tenant that counts the same audience value. It therefore does not prove rule 4. Without `tenant_count_scopes`, two tenants in one database that both accept the same root still keep separate counts. With it, the separation holds only inside the ledger processes that share one mapping. The mapping is configuration and is not stored in the database. Every ledger process on one database must use the same mapping. Moving an audience to another tenant while a root is still valid lets the new tenant count that root from zero. The check also lives in the Python acceptance path. A caller that invokes the SQL acceptance function directly bypasses it. A signed field naming the count holder could close this gap only if it is bound to a key that exists at a single primary ledger. A name alone can be copied into a cloned deployment. Such a field needs a new envelope profile version and is not part of `adae-delegation/1`.

`count_holder_not_established` is a relying-party denial. It is not a chain verification error and so is not listed in §8.

## 8. Error codes

The profile defines the following error codes. The reference implementation currently raises `DelegationChainError` (a `ValueError`) with a human-readable message; the mapping below is normative for this profile and machine-readable codes are planned for the reference implementation. Verifiers SHOULD NOT reveal to an unauthenticated caller which check failed beyond a generic "delegation rejected".

| Code | Meaning | Reference message (substring) |
|---|---|---|
| `chain_malformed` | Chain is not a non-empty array | `chain must be a non-empty sequence` |
| `chain_too_long` | Chain exceeds the configured maximum | `exceeds maximum configured depth` |
| `envelope_malformed` | Envelope or payload member set is wrong | `exactly payload and signature`; `missing or unknown fields` |
| `unsupported_version` | `version` is not `adae-delegation/1` | `unsupported delegation version` |
| `field_invalid` | A member has the wrong type or form | `must be a non-empty string`; `three-letter uppercase`; `non-empty string array`; `duplicate values`; `non-negative integer` |
| `hop_mismatch` | `hop` is not the array index | `hop values must be contiguous` |
| `parent_binding_mismatch` | Root has a parent, or child does not bind the exact parent / root_id | `root parent_digest must be null`; `exact preceding parent` |
| `root_issuer_mismatch` | Root issuer is not the expected root principal | `root issuer does not match` |
| `root_key_untrusted` | Root `issuer_key_id` is not a trusted key, or its JWK `kid` differs | `root key is not trusted`; `trusted root key identifier` |
| `issuer_not_parent_delegatee` | Child issuer is not the parent's delegatee | `not the preceding delegatee` |
| `signer_not_delegated_key` | Child key id is not the parent-delegated key | `not the key delegated by its parent` |
| `key_invalid` | A JWK is malformed, not Ed25519, or contains private/extra members | `public JWK must contain exactly`; `Ed25519 OKP`; `private key material`; `requires a kid`; `invalid Ed25519 public key` |
| `signature_invalid` | Signature encoding or verification failed | `base64url`; `signature verification failed` |
| `duplicate_id` | An `id` repeats within the chain | `delegation id is repeated` |
| `principal_cycle` | A principal repeats, or self-delegation | `repeated or self-delegating principal` |
| `outside_validity` | Not yet valid, expired, or empty window | `outside its validity interval` |
| `not_authorized` | Hop beyond `max_hops`, or request not in audience/actions/resources | `does not authorize this hop, audience, or action` |
| `attenuation_violation` | Rule A1–A8 violated | `escalate`; `exceeds parent validity`; `increases parent`; `changes parent budget currency` |

## 9. Security considerations

- **Bearer risk.** A chain is a credential description, not a credential. Without the holder binding in §7 item 1, anyone who observes a chain and a bearer token can replay it. This is the most important deployment requirement.
- **Root trust.** All security rests on the out-of-band `trusted_root_keys` and `expected_root_issuer`. They MUST come from an authenticated registry scoped to the tenant and issuer, never from the chain, a token header, or a URL in the request.
- **Algorithm agility.** Version 1 fixes Ed25519 and has no `alg` member, which removes algorithm-confusion attacks. A future algorithm (for example ML-DSA for post-quantum) requires a new version identifier.
- **Canonicalization.** Signature checks depend on byte-exact JCS. Implementations MUST reject duplicate member names at parse time; otherwise two parsers can disagree on which value was signed. Cross-implementation JCS test vectors are RECOMMENDED.
- **Key compromise.** Compromise of a delegatee's private key lets an attacker mint sub-delegations within that delegatee's authority until the key, or an ancestor delegation, is revoked. Relying parties MUST check key revocation, not only delegation revocation (§7 item 2). Short validity windows limit exposure.
- **Denial of service.** Verification cost is linear in chain length. Verifiers MUST bound chain length and SHOULD bound the size of `audience`, `actions` and `resources` arrays and the total request size before parsing.
- **Privacy.** Chains reveal the full delegation path, principals and limits to every relying party. Deployments SHOULD use pseudonymous principal identifiers where full names are not needed and SHOULD treat stored chains as sensitive.
- **Time.** Relying parties need a trustworthy clock. An attacker who controls the verifier's clock can revive expired delegations.
- **Ceilings without enforcement.** `max_calls` and `max_spend_minor` have no effect unless the relying party enforces them atomically across all instances.

## 10. Registries (IANA-style)

This specification establishes the following registries, maintained in this repository. Changes are by pull request with **Specification Required** review by the project maintainers (RFC 8126 §4.6).

### 10.1 ADAE Delegation Profile Versions

| Identifier | Signature algorithm | Canonicalization | Reference |
|---|---|---|---|
| `adae-delegation/1` | Ed25519 (RFC 8032) | JCS (RFC 8785) | this document |

### 10.2 ADAE Delegation Error Codes

Initial contents: the codes in §8. New codes require a description and the condition that triggers them.

### 10.3 ADAE Action Identifiers (convention)

Action identifiers SHOULD take the form `<domain>:<verb>` (for example `payment:read`, `payment:create`). This registry records identifiers that the reference adapters use; it does not constrain deployments.

| Identifier | Meaning | Used by |
|---|---|---|
| `payment:read` | Read payment or account state | tests, examples |
| `payment:create` | Initiate a payment | tests, `PaymentReferenceExecutor` (simulated) |

## 11. References

- [RFC 2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14.
- [RFC 8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14.
- [RFC 4648] The Base16, Base32, and Base64 Data Encodings.
- [RFC 7493] The I-JSON Message Format.
- [RFC 7638] JSON Web Key (JWK) Thumbprint.
- [RFC 8032] Edwards-Curve Digital Signature Algorithm (EdDSA).
- [RFC 8037] CFRG Elliptic Curve Diffie-Hellman (ECDH) and Signatures in JSON Object Signing and Encryption (JOSE).
- [RFC 8126] Guidelines for Writing an IANA Considerations Section in RFCs.
- [RFC 8785] JSON Canonicalization Scheme (JCS). (Informational.)
- Related ADAE documents: [`responsibility-binding-v1.md`](responsibility-binding-v1.md), [`cross-layer-binding-v1.md`](cross-layer-binding-v1.md), [`threat-model.md`](threat-model.md).

## Appendix A. Example (informative)

A two-hop chain with abbreviated keys and signatures. Real values are produced by `sign_delegation`; see `tests/test_delegation.py` and `tools/check_delegation_schema.py`.

```json
[
  {
    "payload": {
      "version": "adae-delegation/1", "id": "node-0", "root_id": "root-1",
      "parent_digest": null, "hop": 0,
      "issuer": "org:acme", "issuer_key_id": "root-key", "delegatee": "agent:a",
      "audience": ["payments-api"], "actions": ["payment:read", "payment:create"],
      "resources": ["account:123"], "not_before": 1796039900, "expires_at": 1796043600,
      "max_hops": 4, "max_calls": 10, "max_spend_minor": 1000, "currency": "USD",
      "delegatee_signing_key": {"kty": "OKP", "crv": "Ed25519", "kid": "a-key", "x": "<43 chars>"}
    },
    "signature": "<86 chars: Ed25519 by root-key over JCS(payload)>"
  },
  {
    "payload": {
      "version": "adae-delegation/1", "id": "node-1", "root_id": "root-1",
      "parent_digest": "<SHA256hex(JCS(envelope 0))>", "hop": 1,
      "issuer": "agent:a", "issuer_key_id": "a-key", "delegatee": "agent:b",
      "audience": ["payments-api"], "actions": ["payment:read"],
      "resources": ["account:123"], "not_before": 1796039900, "expires_at": 1796043600,
      "max_hops": 4, "max_calls": 8, "max_spend_minor": 800, "currency": "USD",
      "delegatee_signing_key": {"kty": "OKP", "crv": "Ed25519", "kid": "b-key", "x": "<43 chars>"}
    },
    "signature": "<86 chars: Ed25519 by a-key over JCS(payload)>"
  }
]
```

Fixed-key test vectors (valid and invalid, with expected bytes, digests and signatures) are planned as part of the conformance work and are not yet in this document.
