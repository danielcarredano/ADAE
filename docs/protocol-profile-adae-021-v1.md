# ADAE 0.21 Dual-Layer Attestation and Cascading Revocation Profile

**Status:** implementation profile, draft for interoperable review  
**Profile release:** ADAE 0.21.0  
**Date:** 2026-12-02  
**Normative language:** The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be interpreted as described by RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

This document specifies the composition of ADAE's application-layer delegation, network-layer workload identity, request proof-of-possession, atomic action acceptance, cascading revocation, signed action receipts, transparency evidence, and cross-organization responsibility binding. It is intended to let independent implementations interoperate with the reference implementation and the published conformance corpus.

This is a protocol profile, **not a security certification**, a claim of formal verification, or a claim that a particular deployment is production-ready. Implementations MUST identify the exact profile and feature set they support. A deployment MUST NOT infer support for a feature merely because another ADAE component supports it.

## 1. Scope and protocol layers

ADAE binds a single delegated action to two independently authenticated layers:

1. **Network/workload layer.** A mutually authenticated TLS peer carries a verified SPIFFE workload identity. A deployment can use SPIRE Workload API-issued X.509-SVIDs and trust bundles. The peer certificate and workload identity are bound to the application credential and request.
2. **Application/delegation layer.** A root-authorized Ed25519 delegation chain grants progressively attenuated authority. The terminal delegatee proves possession of its own Ed25519 key for the exact request. The OAuth access token, when used, is independently verified and certificate-bound.

A successful request is not the result of either layer alone. A relying party MUST bind the tenant, workload peer, certificate thumbprint, OAuth subject/client, terminal delegatee, complete ordered delegation-digest chain, action, resource, audience, nonce, and current revocation state to the same operation.

The implementation is split into profiles with independent version identifiers:

| Concern | Profile / format | Reference implementation |
|---|---|---|
| Signed delegation envelope | `adae-delegation/1` | `ada_ledger.delegation` |
| Hardened request | `adae-hardened-request/1` | `ada_ledger.request_path` |
| Delegatee proof | `adae-delegatee-pop/1` | `ada_ledger.binding` |
| Cross-layer request binding | `adae-request-binding/1` | `ada_ledger.binding` |
| Signed action receipt | `adae-action-receipt/1`, JWS `typ=adae-receipt+jws` | `ada_ledger.receipts` |
| Signed evidence | JWS `typ=adae-evidence+jws` | `ada_ledger.receipts` and `ada_ledger.provenance_verify` |
| Cross-organization responsibility | COSE_Sign statement | `ada_ledger.cross_org_responsibility` (legacy alias `ada_ledger.liability`) |
| Revocation delivery | tenant-ordered epoch/event profile | `ada_ledger.revocation_delivery` |
| Transparency checkpoint | C2SP tlog note and witness cosignatures | `ada_ledger.tlog`, `ada_ledger.witness` |
| 0.21 conformance corpus | `adae-conformance-report/1` | `conformance/` |

The standalone `adae-delegation/1` envelope is specified in [the delegation profile](protocol-profile-adae-delegation-v1.md). This document specifies how that envelope is composed with the 0.21 controls; it does not redefine its wire fields.

## 2. Trust and identity model

### 2.1 Tenant authority and root keys

A deployment MUST resolve delegation root keys in the context of the authenticated tenant and the root issuer. A caller-supplied public key MUST NOT become trusted merely because it is included in a request. Root key lookup, key activation/revocation state, tenant identity, and accepted profile MUST come from configured trust state.

The tenant boundary MUST be derived from authenticated workload identity or another explicitly configured trusted tenant mapping. A request MUST NOT select a tenant by an untrusted body field and then use that same field as proof of tenant membership.

### 2.2 Network/workload identity

When mTLS is required, the server MUST validate the client certificate path against the active trust bundle, check the expected SPIFFE trust domain and exact workload allowlist, enforce certificate validity, and apply the configured CRL policy. A certificate presented on the TLS connection is not, by itself, proof that an arbitrary application request is authorized.

A production deployment SHOULD use short-lived workload credentials and atomically replace complete identity/trust snapshots. A trust-bundle or certificate refresh failure MUST NOT silently weaken peer verification. The host's X.509-SVID listener can rotate TLS context per new SNI handshake without rebinding the listener; customer-specific SPIRE and CRL behavior remains a staging validation requirement.

### 2.3 Application credential and certificate binding

An OAuth access token MUST be signature-verified against its issuer's configured keys and validated for issuer, audience, expiry, not-before, and client/subject policy. When the token contains `cnf.x5t#S256`, its certificate thumbprint MUST equal the thumbprint of the certificate authenticated on the current TLS connection. If token policy requires certificate confirmation, an absent or mismatched confirmation MUST fail closed.

The tenant claim, if present in the token, MUST agree with the tenant derived from the authenticated workload identity. A relying party MUST NOT treat an unverified JWT payload as authenticated identity evidence.

### 2.4 Terminal delegatee proof-of-possession

The terminal delegatee MUST prove possession of the Ed25519 key authorized by the terminal delegation. The proof is a compact JWS:

- protected header: exactly `alg=EdDSA`, the terminal delegatee key identifier in `kid`, and `typ=adae-delegatee-pop+jws`;
- payload profile: `adae-delegatee-pop/1`;
- required payload members: `profile`, `aud`, `tenant_id`, `request_digest`, `cnf`, `jti`, `iat`, and `exp`;
- JWS header and payload are JCS-canonicalized before signing;
- the signature MUST verify under the terminal delegatee public key;
- `request_digest` MUST be SHA-256 over JCS of the tenant, action, resource, audience, amount in minor units, currency, digest of canonicalized action parameters, and complete ordered delegation-digest chain;
- `aud` and `tenant_id` MUST equal the values independently established by the verifier;
- `iat` MUST be no more than five seconds in the future; `exp` MUST be after the verifier time; and `exp - iat` and proof age MUST NOT exceed the configured maximum (60 seconds by default);
- when certificate binding is in force, `cnf.x5t#S256` MUST equal the authenticated TLS peer certificate thumbprint;
- `jti` MUST be 22 through 128 characters and MUST be consumed as a one-time identifier by the acceptance path.

The proof protected header type is `adae-delegatee-pop+jws`; the payload profile is `adae-delegatee-pop/1`. The resulting verified request-binding evidence uses profile `adae-request-binding/1` and includes tenant, mTLS peer, certificate thumbprint, application principal, delegatee-key thumbprint, proof method/nonce, token subject, and binding digest.

A proof copied to a different action, tenant, audience, delegation chain, certificate, or request MUST be rejected. A relying party MUST atomically consume the proof identifier or a request nonce in the same acceptance transaction that linearizes the action; signature verification alone does not prevent replay.

### 2.5 HTTP message signatures

Where the RFC 9421 request path is enabled, the client MUST sign the exact HTTP message components required by the configured profile, including the body digest and request-target components. The server MUST verify the message signature against the expected authenticated delegatee key and reject missing, stale, duplicated, malformed, or differently bound signature components. A request body MUST NOT be parsed and reserialized before checking a signature over the transmitted representation.

## 3. Delegation chain, scope attenuation, and depth

Each chain element MUST be a signed `adae-delegation/1` envelope. The verifier MUST validate the complete ordered chain from a tenant-trusted root. Each non-root hop MUST bind to the immediately preceding hop by parent digest, issuer/delegatee continuity, and root identity. Every signature MUST verify using the public key authorized by its parent.

Authority MUST only narrow as the chain advances. At minimum, the verifier and acceptance function MUST enforce the envelope profile's attenuation rules for call ceilings, spend ceilings, currency, validity interval, hop allowance, and the set-valued action/resource/audience scopes. A child MUST NOT add authority that its parent did not grant. A relying party MUST evaluate the requested action, resource and audience against the terminal hop, not against a broader ancestor.

The library verifier accepts an explicit `max_chain_length` parameter bounded by the implementation. The hardened ADAE 0.21 request path and SQL acceptance boundary both enforce **1 through 16 envelopes**. An application using the request/acceptance API MUST NOT raise this service limit by configuring only the Python verifier; all enforcement layers must agree. Root-only delegations are valid when their signed scope authorizes the requested operation.

The server MUST derive spend/call ceilings and revocation dependencies from the verified signed envelopes. It MUST NOT trust caller-supplied digests, hop indexes, maximum amounts, usage ceilings, dependency lists, or claims that a child was attenuated. Monetary amounts expressed in minor units MUST be non-negative JSON integers; decimal, string, boolean, or floating-point representations MUST be rejected rather than truncated or rounded.

## 4. Request acceptance and one-time execution

### 4.1 Single acceptance path

All supported acceptance entry points MUST converge on the same tenant-scoped ledger operation. The 0.21 reference path verifies the chain and transport/application bindings in the service, then calls `public.ada_accept_action_v4` for database-linearized acceptance. The database function independently re-derives the data it can validate from the canonical signed envelope bytes.

### 4.2 Atomic invariants

Within the tenant's acceptance/revocation serialization boundary, the ledger MUST:

1. verify the tenant and registered consumer context;
2. verify the tenant's revocation epoch history is complete and hash-linked;
3. ensure the consumer has acknowledged every revocation event through the current epoch;
4. require the caller's epoch claim to equal the current durable head and to be within the configured observation-age bound (the default is five seconds; a deployment policy may select a value from zero through the SQL hard ceiling of sixty seconds. High-assurance deployments SHOULD retain a bound of five seconds or less);
5. recompute every delegation-envelope digest from the canonical envelope bytes;
6. validate root/child linkage, hop indexes, signed scope, attenuation, validity, and terminal action/resource/audience binding;
7. derive the revocation subject set and reject every active applicable revocation;
8. validate the action nonce, expiry, consumer identity, amount and usage ceilings;
9. atomically consume the replay identifier/nonce and persist the accepted action;
10. create the signed action receipt and append its transparency leaf in the same transaction when provenance is enabled;
11. bind any required cross-organization responsibility statement to the exact hop and registered terms.

Any invariant failure MUST reject the request without executing the downstream tool/action. An execution adapter MUST only run after a successful, durable acceptance claim and MUST use the accepted request/receipt identifiers for idempotency. A lost acknowledgement MUST be reconciled against the durable acceptance record; it MUST NOT trigger a second side effect.

### 4.3 Execution-time recheck

Before a downstream side effect, the execution boundary MUST re-check the accepted action's validity deadline and revocation dependencies, and MUST ensure that the request has not already been consumed. A deployment that uses the optional keep-alive connection revocation guard MUST obtain server-verified current identity/revocation state; an unverified client status header is never sufficient.

## 5. Cascading revocation

### 5.1 Subject classes and authority

Revocation subjects are typed. The 0.21 implementation models delegation/passport principals, agent and issuer keys, executor/organization/authority keys, workload identity issuers, trust anchors, and certificate-related identities. A revocation event MUST be tenant-bound, authenticated by an authorized revocation authority, scoped to a subject the issuer is allowed to revoke, and assigned a unique identifier and effective time.

A delegatee MUST NOT revoke its own ancestors, the root issuer, or identities outside the authority granted to it. Administrative or tenant-root authorities are separate from ordinary delegation issuers. Revocation authority MUST be verified independently of the party whose delegation is being revoked.

### 5.2 Cascade semantics

A revocation of a delegation MUST invalidate that delegation and every descendant hop that derives authority from it. Revocation of a principal/key identity MUST invalidate every delegation node that depends on that identity, plus its descendants. A revoked executor/workload or transport identity MUST prevent the operation from being admitted even if the application delegation chain is otherwise valid.

A later event MUST NOT restore authority removed by an earlier effective revocation. Future-effective revocations MUST NOT be applied before their effective time. Duplicate event identifiers, cross-tenant events, malformed subject digests, broken epoch links, and incomplete histories MUST be rejected. The cascade evaluator MUST preserve a verifiable relationship between the original subject, the source revocation event, and every affected delegation hop.

### 5.3 Delivery and freshness

Revocation events are delivered to registered consumers in strict tenant-epoch order. A consumer MUST acknowledge the exact event digest and epoch. It MUST NOT acknowledge an event that it has not durably applied. Duplicate delivery MAY be idempotent only when it is byte-for-byte the same event at the same epoch; forks, gaps, rollback, or conflicting reuse MUST fail closed.

The request admission path MUST not accept based on a stale or incomplete consumer projection. In the default profile, revocation state is checked with a five-second maximum observation age and exact equality to the current epoch. A deployment MAY choose a stricter bound. If the ledger is unavailable, the history is inconsistent, an acknowledgement is missing, or freshness cannot be established, authorization MUST fail closed.

## 6. Signed receipts and independent provenance

### 6.1 Action receipt

An accepted action receipt is a compact JWS with protected header exactly `{ "alg": "EdDSA", "kid": <trusted receipt-key-id>, "typ": "adae-receipt+jws" }`. Its payload MUST be JCS canonicalized and MUST identify `adae-action-receipt/1`. It binds at least the tenant, action JTI and digest, previous action digest when present, ordered delegation digests, terminal delegatee, consumer, verification digest, request-binding digest when present, accepted revocation epoch, issue time, and transparency-log origin.

The receipt signer MUST be an Ed25519 signer selected by trusted deployment policy. The key identifier alone does not establish trust; offline verification requires an independently configured public key or fingerprint. Receipt and evidence signing keys SHOULD be isolated from application request credentials. Production deployments SHOULD use a durable KMS/HSM-backed signer.

### 6.2 Transparency leaf and checkpoint

The receipt leaf is the JCS encoding of the action digest, receipt digest, tenant, and leaf kind. It is appended to the tenant's Merkle transparency log in the same database transaction as the acceptance/receipt record. The Merkle log uses RFC 6962 leaf/node hashing rules and exposes inclusion and consistency proofs.

A checkpoint MUST be signed by the configured log key and cosigned by at least the configured quorum of distinct witness keys. A log key MUST NOT count as a witness. Multiple key names for the same public key MUST count as one witness. Witnesses SHOULD be operated by independent administrative domains. Each witness MUST remember its latest accepted tree size/root for the log origin and MUST reject a checkpoint that rolls back or equivocates against its witnessed history.

A checkpoint verifier MUST validate the exact origin, log signature, configured witness identities, independent-key quorum, and signature encoding. A relying party MUST also verify Merkle inclusion and, when comparing checkpoints, the consistency proof between tree heads. A valid signature without a valid inclusion/consistency proof is not proof that a specific action is in the witnessed log.

### 6.3 Evidence bundle verification

An evidence bundle MUST be verifiable without querying the ADAE operator. It MUST carry the signed receipt/evidence, the public-key identifiers needed to select independently trusted keys, the relevant checkpoint, and the inclusion proof. The offline verifier MUST recompute content digests and independently verify receipt signature, evidence signature, checkpoint signature, witness quorum, log origin, and Merkle inclusion/consistency. Any changed byte, mismatched digest, untrusted key, invalid proof, or insufficient witness quorum MUST cause verification failure.

The bundle is evidence of the claims and log inclusion it actually verifies. It is not by itself a legal conclusion, proof of an external tool's real-world effect, or proof that a witness operator was organizationally independent.

## 7. Cross-organization responsibility binding

When a delegation crosses organization boundaries and the deployment policy requires cross-organization responsibility binding, the hop MUST carry a COSE_Sign statement with exactly two signatures: one from an active key controlled by the delegator organization and one from an active key controlled by the delegatee organization. The signed statement MUST bind the tenant, exact hop index and delegation digest, delegator/delegatee principals and organizations, and the registered terms identifier, version, and digest.

The verifier MUST check both signatures against the respective organization's active registered key set. The two signatures MUST be distinct and MUST belong to distinct organizations. The terms digest MUST match the digest registered for the exact terms identifier and version. A statement for a different hop, tenant, principal, organization, terms version, or terms digest MUST be rejected.

This cryptographic binding records that the identified keys signed the statement. It does not decide the legal enforceability of the terms, the authority of a signatory under applicable law, or whether an organization has accepted a particular legal risk. Those questions require independent legal and governance review.

## 8. Open conformance and implementation requirements

### 8.1 Conformance corpus

The release ships a deterministic corpus at `conformance/vectors/` and a machine-readable fingerprint manifest at `conformance/manifest.json`. The current 0.21 corpus contains **58 vectors** across seven suites: delegation, attenuation, binding, revocation, receipts, checkpoints, and liability (legacy suite name for cross-organization responsibility statements). The harness also contains **16 registered adversarial scenarios**. Corpus fingerprints and vector identifiers are normative test inputs; generated output MUST reproduce the committed manifest.

A conforming implementation MUST run all vectors for each profile it claims to support. It MUST reject every invalid vector and accept every valid vector. It MUST preserve stable failure categories where the profile defines them. It MUST NOT pass a vector by silently skipping a suite, converting an adapter failure into a protocol rejection, or treating an unparseable response as invalid input.

### 8.2 Adapter contract

The Python reference package exposes a local verifier and a language-neutral HTTP adapter contract. An implementation MAY expose `POST /conformance/{suite}` on a dedicated test endpoint. The request is one complete vector object. The response MUST be a JSON object containing a boolean `valid`; it SHOULD include a stable, non-sensitive `reason` code. An HTTP transport error, timeout, malformed response, or non-boolean `valid` is an adapter error, not a passing negative test.

Production conformance endpoints MUST be isolated from action execution and MUST NOT expose signing keys or customer data. Production endpoints SHOULD use HTTPS and operator-controlled authentication. Local loopback endpoints MAY be used for development. The reference `HttpAdapter` deliberately provides no production authentication scheme; operators must add a trusted gateway or implement a stronger adapter for hosted testing.

### 8.3 Reference implementation and SDK

The `agent-delegation-attestation-ledger` Python distribution is the reference implementation and SDK for this profile. It includes signing/verifying primitives, the PostgreSQL ledger adapter, host and MCP integrations, provenance verifier, witness service, and conformance/red-team CLIs. The release keeps the original 0.20 conformance entry point separate from the 0.21 profile runner so a newer corpus does not silently alter older profile semantics.

Other languages MAY implement the same wire profile without importing Python code. They MUST use the published field rules, canonicalization, digests, signature formats, status semantics, and conformance vectors. They SHOULD publish an adapter and test report for the same corpus before declaring interoperability.

### 8.4 Reproduction commands

From a clean checkout, install the package and its test dependencies, then run:

```bash
python -m pip install -e '.[test,host,spire]'
ruff check src tests conformance scripts tools
python -m compileall -q src tests conformance scripts tools
python tools/check_delegation_schema.py
python tools/check_021_conformance_manifest.py
python -m conformance.runner check-vectors
python -m conformance.runner run --target local --report build/conformance/adae-021.json
pytest -q
```

Database-backed tests require a disposable PostgreSQL 17 database configured through `ADA_TEST_DATABASE_URL`. They MUST NOT be pointed at a production/customer database. Worker tests run from `cloudflare/adae-trust-coordinator` using `npm ci` and `npm test`.

## 9. Security considerations and non-goals

Implementations MUST protect signing keys, tenant isolation, revocation ledger integrity, witness independence, database privileges, operator endpoints, and adapter side effects. Service-role or database-owner credentials MUST never be exposed to clients. The application-layer chain cannot compensate for a compromised root key, compromised receipt signer, malicious database administrator, or a colluding log-and-witness quorum.

A five-second revocation bound is a configured freshness objective, not instantaneous global revocation. The PostgreSQL ledger remains the authoritative serialization boundary; a Cloudflare Durable Object or other edge projection is a derived admission/cache layer, not a globally atomic consensus service. No cross-region linearizability is claimed.

The current profile does not claim WIMSE conformance, OCSP support, production-scale load performance, formal verification, independent penetration-test completion, legal enforceability of responsibility terms, certification, or absence of vulnerabilities. Customer KMS/HSM custody, live multi-workload SPIRE/CRL staging, high-availability/failover, sustained scale testing, tenant-isolation review, independent protocol review, and penetration testing remain deployment gates.

## 10. References

- RFC 2119, *Key words for use in RFCs to Indicate Requirement Levels*.
- RFC 8174, *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*.
- RFC 8785, *JSON Canonicalization Scheme (JCS)*.
- RFC 6962, *Certificate Transparency* (Merkle tree hashing and proofs).
- RFC 7515, *JSON Web Signature (JWS)*.
- RFC 8705, *OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens*.
- RFC 9421, *HTTP Message Signatures*.
- RFC 8693, *OAuth 2.0 Token Exchange*.
- RFC 9162, *Certificate Transparency Version 2.0*.
- SPIFFE specifications for workload identity and X.509-SVIDs.
- C2SP `tlog` and `tlog-witness` format specifications.
- RFC 9052, *CBOR Object Signing and Encryption (COSE): Structures and Process*.

The standards list identifies formats and design references used by the implementation. It does not assert conformance to every referenced standard or draft.
