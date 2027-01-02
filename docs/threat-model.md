# ADAE Threat Model

**Scope:** ADAE 0.21.0 dual-layer integration candidate  
**Status:** engineering threat model; not an independent assessment or certification  
**Review date:** 2026-12-02

This document describes the trust boundaries, assets, adversaries, mitigations and known residual risks in the 0.21 integration branch. It reflects the implementation and tests on this branch, not a claim that every optional deployment control is enabled in every environment. For normative wire semantics see the [ADAE 0.21 protocol profile](protocol-profile-adae-021-v1.md).

## 1. Design goals

- **G1 — Dual-layer identity:** Bind authenticated network/workload identity to application credentials, an attenuated delegation chain and terminal delegatee proof-of-possession.
- **G2 — Least-privilege delegation:** Verify every signed hop, enforce monotonic attenuation and cap the hardened request path at 16 envelopes.
- **G3 — Fail-closed revocation:** Enforce typed, scoped, cascading revocation at acceptance, with durable epoch history and bounded freshness.
- **G4 — Independent provenance:** Issue signed action receipts, append Merkle leaves transactionally, and verify signed checkpoints with an independent witness quorum.
- **G5 — Cross-organization responsibility:** Bind required cross-organization hops to a two-party signed statement and registered terms digest.

## 2. Assets

| Asset | Security property |
|---|---|
| Delegation and workload signing keys | Confidentiality, integrity, controlled rotation and revocation |
| Root trust anchors and organization keys | Tenant isolation, approved membership and scoped authority |
| Tenant identities, action requests and resources | Correct principal/resource binding and non-disclosure across tenants |
| Revocation events, epoch chain and consumer acknowledgements | Completeness, order, authenticity and freshness |
| Budgets, nonces, action claims and receipts | Atomicity, replay resistance and auditability |
| Transparency leaves, checkpoints and witness state | Tamper evidence, consistency and independently verifiable inclusion |
| Responsibility terms and signatures | Integrity and binding to the exact delegation hop |
| Runtime database credentials, KMS/HSM keys and build provenance | Least privilege and supply-chain integrity |

## 3. Trust boundaries

| ID | Boundary | Principal crossing it | Required protection |
|---|---|---|---|
| TB1 | Network | Caller workload to ADAE host | TLS; mTLS and authenticated SPIFFE peer when configured as required |
| TB2 | Application | Token, request and delegation to verifier | Verified OAuth/JWT-SVID, Ed25519 chain, request signature and delegatee proof |
| TB3 | Database | ADAE service to PostgreSQL | TLS, restricted runtime role, tenant-scoped RLS and safe `SECURITY DEFINER` functions |
| TB4 | Side effect | Execution gateway to downstream tool/API | Durable one-time claim, accepted request binding, expiry/revocation recheck and downstream idempotency |
| TB5 | Evidence | Operator to auditor/relying party | Signed evidence, public-key pinning, checkpoint, witness quorum and inclusion proof |
| TB6 | Revocation | Authority/ledger to consumers | Authorized event, ordered durable outbox, exact digest+epoch acknowledgement and freshness gate |
| TB7 | Transparency | Log to witness and auditor | Signed checkpoint, independent witness keys, monotonic witness state and Merkle proofs |
| TB8 | Supply chain | Contributor/build system to release | Review, pinned CI actions, dependency audit, SBOM and reproducible verification records |
| TB9 | Tenant | Tenant A to tenant B | Tenant-scoped root keys, database predicates, RLS and serialized per-tenant acceptance |

**Trusted components and assumptions:** PostgreSQL superuser/host OS, the cryptographic primitives, configured OIDC issuer, SPIRE authority, configured root-key administrators, and the relying-party clock within the deployment's allowed skew. Compromise of a root trust anchor, the host, or a database superuser is not fully prevented by the application protocol.

## 4. Adversaries

| ID | Adversary | Capabilities | Desired outcome |
|---|---|---|---|
| ADV1 | Malicious delegated agent | Own signing key, valid but limited chain, crafted/replayed requests and concurrent calls | Exceed scope/budget, replay or continue after revocation |
| ADV2 | Compromised executor/workload | Valid workload credential or executor key in one tenant | Claim unauthorized actions, replay receipts or misstate side effects |
| ADV3 | Malicious log/database operator | Rewrites storage or serves chosen log views | Hide, alter or fork history |
| ADV4 | Colluding witnesses | Controls some witness keys | Cosign a split view or undermine independent transparency |
| ADV5 | Rogue tenant administrator | Controls one tenant's users/configuration | Escalate inside tenant or reach another tenant |
| ADV6 | Network attacker | Observe, delay, drop and replay traffic but cannot break correctly configured TLS | Replay, substitute or delay requests and revocations |
| ADV7 | Supply-chain attacker | Compromised dependency, action, maintainer account or release path | Ship a malicious artifact |

## 5. STRIDE analysis and implementation status

The following status describes the 0.21 code and tests. **Enforced** means a check is present on the hardened acceptance path and covered by tests. **Configured** means the operator must enable or supply a deployment-specific trust control. **Partial** means the mechanism exists but an operational or integration gap remains. **Gap** means not implemented in this candidate.

### 5.1 Spoofing

| Threat | Mitigation | Status |
|---|---|---|
| Untrusted root issuer/key | Tenant- and issuer-scoped trusted root-key lookup; Ed25519 signature and parent binding | Enforced |
| Forged or replayed delegatee identity | Terminal-key proof-of-possession JWS, exact request digest, audience, tenant, JTI and optional certificate confirmation; nonce/JTI consumption | Enforced on 0.21 acceptance path |
| Wrong workload or transport identity | Verified SPIFFE SVID/audience, authenticated TLS peer and certificate thumbprint binding | Configured; customer SPIRE/CRL integration still requires staging validation |
| Cross-tenant substitution | Tenant derived from configured workload trust-domain mapping and checked against application/binding claims and database tenant predicates | Enforced when tenant mapping is correctly configured |
| Unapproved trust-anchor activation | Existing two-person trust-anchor approval and proof-of-possession lifecycle | Enforced by trust-anchor workflow |

### 5.2 Tampering

| Threat | Mitigation | Status |
|---|---|---|
| Modify a delegation after signing | Strict parsing, JCS canonicalization, Ed25519 signatures and signed-envelope digest | Enforced |
| Splice or widen a child chain | Parent digest, issuer/delegatee continuity, root binding, hop index and attenuation checks | Enforced; hardened request path capped at 16 hops |
| Replace request data after signing | RFC 9421 message signature where enabled; delegatee proof binds the exact action and ordered chain digest | Enforced for configured signed-request profile |
| Caller supplies false ceilings or dependencies | Server recomputes envelope digests, signed ceilings and dependency set; v4 SQL acceptance rechecks signed data | Enforced on v4 path |
| Rewrite a row or fork the transparency log | Append-only application controls plus signed receipts, checkpoint signatures, external witness quorum and inclusion/consistency proofs | Partial; external witness independence and monitoring are operational requirements |
| `search_path` or function-shadowing attack | Pinned safe search path and schema-qualified security-critical SQL functions | Enforced by 0.21 migrations and layout tests |

### 5.3 Repudiation

| Threat | Mitigation | Status |
|---|---|---|
| Delegator denies a signed hop | Ed25519 signature over the canonical delegation envelope | Enforced |
| Operator fabricates or omits an accepted action | Signed receipt, transactionally appended Merkle leaf, offline verifier and witness-cosigned checkpoint | Enforced in the reference evidence path; witness independence remains operational |
| Executor claims an external side effect happened | One-time execution claim, receipt binding and outcome evidence | ADAE records the claim/outcome; exactly-once semantics at arbitrary downstream APIs are not claimed |
| Organization disputes responsibility | Two distinct organization signatures bound to the exact hop and registered terms digest | Cryptographic binding enforced where required; legal enforceability is not determined by ADAE |

### 5.4 Information disclosure

| Threat | Mitigation | Status |
|---|---|---|
| Cross-tenant row access | Tenant predicates, RLS and restricted RPC grants | Enforced in the tested schema; deployer permissions remain important |
| Credentials exposed to clients | Database/signing credentials remain server-side; KMS signer interface and restricted operator flows | Enforced by design; deployment secret custody is configured |
| Metadata leaks delegation relationships | TLS and pseudonymous identifiers/opaque key IDs | Partial; data minimization and logging policy are deployment responsibilities |
| Error details disclose internals | Stable rejection categories and sanitized CLI failure output | Partial; production gateways must avoid returning internal exception detail |

### 5.5 Denial of service

| Threat | Mitigation | Status |
|---|---|---|
| Oversized or deeply nested chains | Strict parsing and 1..16 envelope bound on request/SQL acceptance path | Enforced |
| Replay races and concurrent budget overrun | Tenant-scoped serialization, atomic nonce/action consumption and ancestor budget accounting | Enforced; throughput limits require workload benchmarking |
| Stale or blocked revocation consumer | Ordered delivery, exact event/epoch acknowledgement, freshness/history checks and fail-closed acceptance | Enforced; fail-closed behavior trades availability for revocation safety |
| Very large revocation graph or tenant hot spot | Graph traversal and per-tenant serialization | Partial; sustained production-scale complexity/latency benchmarks remain open |
| Unknown key or provider outage | Bounded verification and fail-closed trust resolution | Enforced for authorization; rate limiting/alerting are deployment responsibilities |

### 5.6 Elevation of privilege

| Threat | Mitigation | Status |
|---|---|---|
| Spend/call ceiling inflation | Signed monotonic ceilings rechecked by SQL; integer minor-unit validation | Enforced |
| Act after parent/key/principal/workload revocation | Typed subject dependency set, cascading ancestor/descendant graph and per-request epoch freshness | Enforced at acceptance; optional keep-alive connection guard must be enabled for connection-level termination |
| Revoke a subject outside issuer authority | Signed revocation request and scoped revocation authority | Enforced |
| Execute after delegation expiry or duplicate action | Stored validity/deadline, claim-time checks and one-time identifiers | Enforced |
| Bypass the single v4 acceptance path | Legacy v3 service-role acceptance is revoked by the final migration; all runtime adapters are expected to use v4 | Enforced by migration and integration tests |

## 6. Repository and supply-chain controls

The current candidate includes an Apache-2.0 license and project notice; private vulnerability reporting; contribution and conduct policies; pinned CI action SHAs; least-privilege workflow permissions; Python and Worker dependency audits; static analysis; CycloneDX SBOM generation; packaging checks; reproducible conformance vectors; and GitHub Actions verification. The exact controls must be checked in the versioned workflow and tagged release artifacts; a local source checkout alone does not attest a published package.

## 7. Residual risks

| ID | Risk | Why it remains | Required follow-up |
|---|---|---|---|
| R1 | Witness independence and quorum collusion | Cryptographic key distinctness is testable; separate ownership, custody, monitoring and resistance to collusion are organizational properties | Operate at least two independently administered production witnesses; add checkpoint gossip/monitoring |
| R2 | Malicious database superuser or compromised host | A database/host administrator can rewrite local storage or steal runtime secrets; remote witnesses may detect inconsistent history but cannot prevent all compromise | Independent infrastructure review, key isolation, monitored backups and incident response |
| R3 | Tenant/root trust configuration error | A correct cryptographic verifier can still enforce a wrongly configured trust-domain or root-key mapping | Customer-by-customer trust-domain review and staged tenant-isolation testing |
| R4 | Throughput and revocation graph scale | Tenant serialization and graph traversal add cost; CI tests do not establish sustained production-scale SLOs | Benchmark realistic multi-hop, revocation fan-out and concurrent workloads |
| R5 | Connection-level termination is opt-in | Per-request acceptance is fail-closed; already-open keep-alive/streaming sessions need the connection guard and host-specific drain behavior | Enable and validate guard, HTTP/2 stream closure and reconnect behavior in staging |
| R6 | Cross-organization legal interpretation | Two signatures prove key-authorized statements, not legal authority, enforceability or adequacy of terms | Independent legal review and customer contracting review |
| R7 | Customer KMS/HSM and SPIRE lifecycle | Local interfaces/tests do not prove customer-specific key custody, CA rotation, CRL publication, outage recovery or access control | Customer-like staging with customer-owned keys and live SPIRE/CRL integration |
| R8 | Independent security review not complete | Repository tests and hosted CI are not a penetration test, formal verification or independent protocol review | Commission an independent protocol review, tenant-isolation assessment and penetration test |
| R9 | DPoP and other optional ecosystem profiles | Delegatee PoP and mTLS certificate confirmation are implemented; this is not a claim that RFC 9449 DPoP or every WIMSE draft is implemented | Version and test any additional token-binding adapter before claiming support |
| R10 | No intent judgment ([#96](https://github.com/danielcarredano/ADAE/issues/96)) | ADAE checks the signed chain, the requested action, resource, argument constraints, ceilings, root principal and revocation. It does not judge intent. A call that is inside the grant but made for the wrong principal is accepted | Keep grants and argument constraints narrow; intent and semantic misuse inside a valid grant are out of scope for ADAE |
| R11 | A re-signed retry is indistinguishable from a new order | The execution idempotency key is `adae:<tenant_id>:<action_jti>`. Replay of the same signed request is rejected, but a retry that is signed again with a new `action_jti` gets a new key, so it can cause a second side effect within the delegation's ceilings | Callers must keep a stable `action_jti` across retries of one operation; downstream services should also deduplicate on their own transaction reference |
| R12 | Call and spend counts can be doubled across ledgers or tenants | Counts are kept per `(tenant_id, delegation_digest)`. A root whose audience covers services on two ledgers, or two tenants on one ledger, is counted separately in each, so the effective ceiling can be doubled. Draft [#103](https://github.com/danielcarredano/ADAE/pull/103) adds an application configuration mapping only, with no database-side mapping | The deployment must map each audience to exactly one ledger and tenant |

## 8. Status of the design goals

| Goal | 0.21 implementation status | Qualification |
|---|---|---|
| G1 Dual-layer binding | **Implemented in the configured 0.21 request path** | Customer workload trust bundles, mTLS policy and token-binding configuration still require deployment validation |
| G2 Multi-hop attenuation | **Implemented** | Signed chain and ceiling checks; request/SQL acceptance capped at 16 envelopes |
| G3 Per-request fail-closed revocation | **Implemented** | Typed identity dependencies, cascading revocation and default five-second epoch observation age; optional connection termination is a separate setting |
| G4 Independent provenance | **Implemented in the reference evidence path** | Signed receipts, Merkle inclusion, checkpoint signatures and witness quorum; real-world witness independence is operational |
| G5 Cross-organization responsibility | **Implemented cryptographically when required by policy** | Exact-hop and terms binding; no legal enforceability claim |

## 9. Review triggers

Review this threat model whenever a wire format/profile, acceptance/execution SQL, trust-anchor or revocation lifecycle, identity mechanism, witness policy, license, release workflow or supported version changes, and after any security advisory or independent review.
