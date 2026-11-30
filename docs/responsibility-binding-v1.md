# ADAE Responsibility Binding Profile v1

**Status:** Protocol specification, JSON Schema, and Python reference signer/verifier implemented  
**Purpose:** Preserve cryptographically verifiable assertions, acceptance, and execution accountability at each delegation boundary.

## Record model

A responsibility record binds a signed statement to one exact delegation digest. The statement identifies the delegator and delegatee principals, the authority basis, the exact terms document digest and version, permitted and prohibited actions, resources, obligations, and validity interval.

The delegator signs JCS(statement) with Ed25519. The delegatee then signs a separate acceptance statement containing:
- profile `adae-responsibility-acceptance/1`;
- the SHA-256 digest of JCS(statement);
- the delegatee principal;
- the acceptance timestamp. The acceptance envelope stores the profile, timestamp, algorithm, key ID, and signature; the digest and principal are reconstructed from the immutable statement during verification.

The acceptance signature therefore acknowledges the exact immutable statement, not a mutable web page or a later version of terms. The schema is in `schemas/responsibility-binding-v1.schema.json`.

## Required verifier checks

The reference verifier in `ada_ledger.responsibility` performs these checks:
1. Verify the delegation chain and ensure the record's delegation digest matches the exact signed delegation envelope.
2. Verify the delegator signature against the trusted key bound to the delegator principal.
3. Verify the delegatee acceptance against the trusted key bound to the delegatee principal.
4. Verify tenant, authority-basis, terms, and principal bindings.
5. Require permitted actions/resources to be a subset of the delegation's authority and prohibited actions to be disjoint from permitted actions.
6. Enforce the record validity interval and ensure the accepted terms version is still the one referenced by the immutable digest.
7. Preserve both statements and signatures as append-only evidence.


## Reference API

- `sign_responsibility_record(...)` creates the delegator signature over JCS(statement) and the delegatee acceptance signature over JCS({profile, statement_digest, delegatee_principal, accepted_at}).
- `verify_responsibility_record(...)` requires tenant-scoped principal-to-key mappings, the trusted root keys and delegation chain, expected tenant and authority-basis digest, and the current terms digest/version. It verifies the exact signed delegation hop and requires permitted actions/resources to be subsets of that hop.
- The returned `VerifiedResponsibilityRecord` is a verification result, not an authorization token. Callers must still enforce revocation state, live policy, action budgets, and executor binding before accepting an action.

## Legal and operational meaning

The record is evidence of what the parties asserted, which authority basis was referenced, what terms were presented, and whether the delegatee cryptographically acknowledged those exact terms. It does not by itself establish that a person had legal capacity, that the terms are enforceable, or how a court or regulator will allocate liability. Legal effect remains governed by the underlying agreement and applicable law.

The engine must keep separate fields for the technical workload identity, the accountable organization/principal, the person or system that approved the delegation, and the workload that executed the action. Never collapse these into one identity.

## Open provenance requirements

Responsibility records should be linked to the per-hop receipt and terminal executor receipt by digest. A relying party must be able to export the complete evidence package and verify it offline, including the delegation chain, both responsibility signatures, policy version, execution result, and revocation checkpoint. Independent witness checkpoints are required before this can be described as independently anchored provenance.

