# ADAE signed revocation request profile (`adae-revocation-request/1`)

Status: experimental, open conformance profile. The profile describes authorization of a revocation request; it is not itself the durable revocation event or the consumer-delivery protocol.

## Purpose and trust inputs

A request authorizes revocation of one typed subject in one tenant. A verifier must receive its trust inputs from a trusted registry/ledger, not from the request itself:

- the tenant ID;
- active tenant revocation-authority public keys and each key's registered subject;
- for delegated authority, the complete ordered delegation chain and trusted root public keys;
- a verifier-controlled clock.

The signed `iss` claim for a tenant authority must equal the subject stored on the active `revocation_authority` trust anchor selected by `kid`. The verifier checks the key and subject mapping; the PostgreSQL append function repeats the subject, key ID and JWK-thumbprint check while holding a shared lock on the authority row. The signed issuer string alone is never a trust anchor.

## Compact JWS

The protected header is an RFC 8785 JCS object with exactly `alg`, `kid`, and `typ`; `alg` is `EdDSA`, and `typ` is `adae-revocation-request+jws`. The payload is also JCS and has exactly:

- `profile`: `adae-revocation-request/1`;
- `tenant_id`, `jti`, `iss`, `authority` (`tenant` or `delegation`);
- `subject_type`, `subject_digest`, `reason_code`, `effective_at`;
- `scope_chain_digest` (null for tenant authority; SHA-256 hex for delegated authority);
- `iat`, `exp` (integer Unix seconds).

JTI is 1–128 characters to match the durable authorization table's unique `(tenant_id, request_jti)` constraint. The request must have a positive lifetime no longer than 600 seconds; the producer emits a 30–600 second TTL. Issued-at and effective-at may be at most 30 seconds in the future. Subject digests are lowercase 64-character SHA-256 hex, without a prefix. Reason codes are lowercase bounded identifiers. The compact JWS is limited to 16 KiB.

## Authority modes

### Tenant authority

A request signed by a registered active tenant authority key may target any supported tenant subject type. The `iss` must match the registered anchor subject; the request has `scope_chain_digest: null` and no supplied delegation chain.

### Delegation authority

A delegated request includes the complete ordered chain. Every envelope signature, parent digest, root key, attenuation and validity interval is independently verified. The request issuer must be a unique issuer at one chain hop and the request must be signed by the key delegated to that issuer at that hop. The scope digest is:

`SHA-256(JCS([SHA-256(JCS(envelope_0)), ..., SHA-256(JCS(envelope_n))]))`

The target must be within the revoker's subtree beginning at its own hop: a descendant delegation envelope, descendant delegatee principal, or descendant delegatee signing key. Ancestors and the revoker's own principal are outside that subtree. Tenant-only subject types—workload, executor, executor key, certificate, organization key, workload-identity issuer key, trust anchor key and issuer—require tenant authority.

## Durable acceptance and replay

The verifier returns the SHA-256 digest of the exact compact JWS, the verified authority/key metadata, the typed subject and, for delegated requests, the scope-chain digest and hop. It does not append an event or consume a JTI. The service calls `ada_append_authorized_revocation_v1` with the verified authorization and the original signed request. PostgreSQL checks the exact request digest, tenant, active authority subject/key/thumbprint for tenant authority, scope metadata for delegated authority, and appends the event and authorization in one transaction. The unique `(tenant_id, request_jti)` constraint rejects request replay; the authorization table is append-only.

The database does not independently parse the delegation chain or re-verify delegated JWS signatures. Those checks remain the responsibility of the trusted verifier service before it calls the restricted `service_role` function. This boundary must be retained in any alternative implementation.

**Deployment status:** `20261202001000_revocation_authority_subject_binding.sql` is staged as a pending forward migration and is exercised by the disposable PostgreSQL evaluator. It has not been applied to the connected hosted Supabase project. Do not treat the hosted schema as updated until that migration is reviewed, explicitly applied and the resulting migration history is checked.

## Independent implementations and tests

The Python reference target and separately written Go implementation run the same 22 signed request inputs from `interop/go/testdata/revocation_request_v1.json`. The manifest is `src/adae_conformance/revocation_request_v1.json`. Run:

```bash
adae-conformance --profile revocation-request --verbose
cd interop/go
go test -run '^TestPublishedRevocationRequestConformance$' -count=1 -v ./...
go run ./cmd/adae-verify --profile revocation-request -input request-probe.json
```

The vector set covers tenant authority, issuer/key binding, delegated subtree descendants and ancestor/self rejection, tenant-only subject restrictions, cross-tenant requests, wrong-hop signatures, scope digest mismatch, malformed JWS, invalid digest/reason, JTI limits, expiry and tampered chain input. The 2026-12-02 commit-bound Go/Python/PostgreSQL, three-repeat benchmark, red-team and local SPIRE results are summarized in [`scoped-revocation-request-0.23.json`](benchmark-evidence/2026-12-02/scoped-revocation-request-0.23.json). The CLI input supplies `compact_jws`, `tenant_id`, `tenant_authority_keys`, `tenant_authority_subjects`, `scope_chain`, `trusted_root_keys` and ISO-8601 `now`; expected decisions are not accepted as input.

## Non-goals

This profile does not perform the database transaction, revoke credentials at an external CA, deliver events to consumers, prove every consumer has applied a revocation, or linearize a downstream action with the revocation epoch. Those are separate runtime and distributed-systems acceptance requirements.
