# ADAE signed revocation-event conformance profile v1

## Status and purpose

This document defines `adae.revocation-event.v1` for the signed `ada-revocation/1` event envelope consumed by ADAE's revocation ledger and cascade evaluator. It tests the event signature, independently trusted authority, tenant, subject, reason, effective time and compact JWS parsing rules. It is distinct from the later `adae-revocation-ack/1` consumer acknowledgement profile.

The corpus uses ephemeral Ed25519 authority keys, synthetic tenant/subject identifiers and a fixed test clock. The expected verdict remains in the local runner and is never sent to the target. No event is written to a database and no downstream action is executed.

## Profile contents

- **Suite:** `adae.revocation-event.v1`
- **Protocol:** `adae-conformance/revocation-event/1`
- **Corpus:** `src/adae_conformance/revocation_event_v1.json`
- **Builder:** `src/adae_conformance/revocation_event_v1.py`
- **Reference adapter:** `ReferenceRevocationTarget` in `src/ada_ledger/conformance_reference.py`
- **Corpus size:** 33 cases

The profile includes a valid signed event, signature and authority-key failures, header algorithm/type/key-ID failures, issuer/audience/tenant/subject/reason/effective-time substitutions, expiry and clock-skew cases, malformed subject/reason/JTI, unsupported subject types, private JWK material, duplicate JSON names, non-canonical base64url, and compatibility controls for unknown non-critical header and signed payload extensions.

## Required verifier behavior

A conforming verifier receives the compact JWS plus expected context obtained from a trusted authority registry or durable event row. It MUST:

1. Accept only compact EdDSA JWS with protected `typ=ada-revocation+jws`, a host-selected authority key ID, and a public-only Ed25519 authority key.
2. Verify the 64-byte Ed25519 signature over the original compact JWS signing input before trusting the claims.
3. Bind `ver=ada-revocation/1`, `iss`, `aud=ada-revocation-v1`, `tenant_id`, `subject_type`, `subject_digest`, `reason_code`, and `effective_at` to host-supplied expected values.
4. Require a supported subject type, `sha256:` plus 64 lowercase hex digest, a valid reason-code identifier, integer time claims and a non-empty JTI.
5. Reject an issued-at time more than 30 seconds in the future, an expired event, a lifetime greater than 600 seconds, and a future effective time.
6. Reject duplicate JSON member names, malformed or padded base64url, critical JOSE headers, `b64=false`, unknown/untrusted authority keys, private JWK material and signature tampering.
7. Preserve compatibility for unknown non-critical protected-header extensions and additional signed payload members; they remain covered by the signature but are not interpreted by this profile.

The authority public key, key identifier, authority subject, tenant, subject class/digest, reason and effective timestamp are trusted inputs. They MUST NOT be copied from the unverified JWS payload and then treated as their own trust anchor. The Go verifier also returns a `SignedJWSHash` over the exact compact serialization for local audit correlation. That value is not ADAE's durable ledger `event_digest`: the current PostgreSQL append API receives the ledger digest separately from the host. This profile does not derive or validate that database-row digest or the prior-epoch digest link.

## Run

```bash
python -m pip install -e ".[test]"
adae-conformance --profile revocation-event --verbose
```

For an separately written Go implementation:

```bash
cd interop/go
go test -run '^TestPublishedRevocationEventConformance$' -count=1 -v ./...
go run ./cmd/adae-verify --profile revocation-event -input revocation-event-probe.json
```

The 2026-12-02 local reference and Go runs each passed all 33 cases. The machine-readable event-profile manifest is copied verbatim to `interop/go/testdata/revocation_event_v1.json` for the Go test runner. The exact-source test, race, fuzz and CLI record is [`go-revocation-event-cascade-v1.json`](benchmark-evidence/2026-12-02/go-revocation-event-cascade-v1.json).

## Cascade relationship and coverage limits

A successfully verified event is an input to a separate cascade evaluator. The Go package's `ComputeRevocationCascade` consumes only an internally sealed `VerifiedRevocationEvent`; callers cannot change exported event claims after verification and still pass the event as trusted. It computes a local impact view over a delegation parent graph and a typed subject-dependency index: a delegation event affects that node and descendants, while an identity/key event affects its directly dependent nodes and their descendants. It validates graph digests, parent existence, cycle freedom, dependency references, tenant binding, event JTI uniqueness and effective time. Unit tests cover root/child/key branch behavior and malformed graph rejection.

This profile does **not** test or prove:

- Whether the revocation authority was authorized to revoke the requested subject or delegated subtree. That is the separate `adae-revocation-request/1` scoped-authority decision.
- Whether an event JTI is unique in durable storage or was atomically consumed.
- Whether the event and authority decision were persisted in PostgreSQL, linked by contiguous tenant epochs or added to transparency evidence.
- Whether consumers received the event, applied the revoked subject before acknowledging, or processed events in order across multiple workers.
- Whether the cascade view is propagated to remote hosts, SPIRE agents, CRLs, certificates, or external providers.
- Whether an action and a concurrent revocation append are linearized at the PostgreSQL side-effect boundary.

The graph evaluator is an in-memory interpretation of already verified inputs. The durable database and delivery worker remain the authoritative execution path. Passing 32 signed-event vectors and local graph tests is not a distributed cascading-revocation certification, customer deployment assessment or independent security audit.
