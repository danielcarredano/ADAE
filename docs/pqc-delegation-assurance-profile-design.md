# ADAE Post-Quantum Delegation Assurance — profile design

**Status:** design milestone for the draft PQC work in PRs #42 and #44. This document does not enable enforcement, change the v1 wire format, certify an implementation, or authorize production deployment.

**Capability name:** ADAE Post-Quantum Delegation Assurance (PQDA).

**Objective:** make cryptographic policy a first-class part of delegated authority. Every protected delegation hop and every protected execution path must prove that its cryptographic state satisfies an independently authorized policy. A workload may propose a crypto change, but it may not approve its own change, silently downgrade a required primitive, or fabricate evidence that a stronger primitive was used.

## 1. Product promise and boundary

The defensible promise is:

> ADAE can enforce an independently signed, purpose-specific cryptographic policy on explicitly protected delegation and execution paths, and produce verifiable evidence of the policy, observed runtime state, and decision.

This is not a promise that algorithms are unbreakable, that AI has broken a standardized PQC algorithm, or that ADAE protects traffic and actions outside an ADAE-controlled enforcement boundary. Conformance testing validates implementation behavior and downgrade resistance; it does not constitute mathematical cryptanalysis of ML-KEM or ML-DSA.

A missing, stale, unauthenticated, ambiguous, out-of-scope, or unverifiable measurement is **unknown**, never “PQC passed.” A path whose policy requires PQ assurance must fail closed before the protected downstream action.

## 2. Keep profiles separate

ADAE must not turn every PQ-capable configuration into a CNSA 2.0 claim. Profiles have distinct interoperability and assurance purposes.

### 2.1 adae-pq-transition/1 — interoperable PQ/T transition

A general transition profile for deployments adopting TLS 1.3 post-quantum/traditional hybrid key agreement.

- Select only a policy-approved RFC 10024 hybrid group.
- Measure the group negotiated by the completed TLS connection; an advertised or configured group is not evidence of negotiation.
- Prohibit silent classical-only retry when the endpoint is marked PQ-required.
- Permit a compatibility exception only when separately approved, narrowly bound to a tenant, peer, purpose and environment, recorded in the policy chain, and given a short expiry.
- Do not infer PQ peer authentication or PQ application signatures from a hybrid TLS handshake.

This profile is an interoperability profile. It is not a CNSA 2.0 profile or a certification.

### 2.2 adae-cnsa2-target/1 — strict CNSA 2.0-aligned target profile

A separate strict target for deployments whose system owner has selected the NSA CNSA 2.0 algorithm set. The profile must encode the relevant purpose, implementation and deployment requirements, not a single quantum-safe boolean.

The initial algorithm target is:

| Purpose | Target requirement | ADAE enforcement/evidence |
|---|---|---|
| TLS key establishment | ML-KEM-1024; where applicable, evaluate RFC 10024 SecP384r1MLKEM1024 | Prove the actual negotiated hybrid group on the completed connection; reject an unapproved group or unknown measurement |
| Digital signatures | ML-DSA-87 for protected signatures covered by the profile | Verify the actual signature bytes, key identity, algorithm identifier, purpose and policy binding—not merely a supplied algorithm label |
| Symmetric encryption | AES-256 | Record the approved mode, key origin/management, implementation/provider and configuration; AES-256 alone is not a complete deployment profile |
| Hashing | SHA-384 or SHA-512 where required by the selected CNSA 2.0 use | Bind the actual hash operation/profile to the signed evidence and verifier decision |

The table is an ADAE policy target based on the published CNSA 2.0 algorithm set, not a statement that this repository or a customer deployment is CNSA 2.0 compliant. The RFC 10024 group is a candidate TLS mapping for ML-KEM-1024; exact use must be approved by the system owner and validated against the deployed TLS stack and applicable NSA profile. Any required modes, protocols, certificate profiles, key management, validation requirements and exceptions must be represented explicitly before a deployment can claim conformance.

**No automatic equivalence:** ML-KEM key establishment does not make a certificate chain PQ-signed. Hybrid TLS does not make JWT-SVIDs, AATs, delegation tokens, revocation statements, receipts, checkpoints or evidence records PQ-signed. AES-256 does not upgrade asymmetric signatures. Each layer and purpose must be assessed independently.

### 2.3 Future profiles

NIST-aligned general profiles and customer-specific federal or regulated profiles should be independently versioned. A future profile may add SLH-DSA, additional KEM/signature parameter sets, module-validation constraints or customer-specific algorithm-transition dates. Never silently reinterpret an existing profile identifier.

## 3. Multi-hop assurance: the weakest-hop rule

For a delegation chain with hops H1 through Hn, each hop must be checked against the applicable profile and policy epoch. The chain is acceptable only when every required hop is acceptable. The effective assurance level is bounded by the weakest required hop.

A strong final TLS channel cannot repair a classical-only or unverifiable signature earlier in the delegation chain. A policy change at a parent or intermediate hop must be propagated to descendants through ADAE's existing cascading-revocation model.

Every hop's evidence must bind at least:

- the exact issuer and subject workload identities, tenant, delegation-chain digest and hop index;
- action, audience, resource, environment and the attenuated authority;
- profile identifier/version, signed policy digest, epoch and parent-policy digest;
- signature purpose, actual algorithm, key ID and verification result;
- TLS version, actual negotiated group, peer identity and connection generation where TLS is used;
- measurement adapter identity, timestamp, freshness, evidence digest and decision;
- whether the protected downstream action was invoked.

A missing intermediate-hop record, a policy/profile mismatch, or an older acceptable policy replayed into a newer chain must fail closed.

## 4. Extend the schema without weakening v1

Keep adae-crypto-policy/1 immutable. Do not add CNSA semantics to v1 by broadening its current allowlists.

Design adae-crypto-policy/2 with:

1. An explicit profile ID and version (for example adae-pq-transition/1 or adae-cnsa2-target/1).
2. Purpose-specific fields for key establishment, peer-certificate authentication, delegation signatures, revocation signatures, receipt/checkpoint/evidence signatures, symmetric encryption, hashes, MACs and KDFs.
3. Explicit algorithm parameters, key sizes, modes, provider/module identifiers, build digests and configuration digests where the profile requires them.
4. Separate states for required, hybrid-required, allowed-with-expiring-exception and prohibited.
5. Independently signed policy lineage, monotonic epochs, exact parent digests, validity windows, terminal key revocation and an out-of-band trust bootstrap.
6. Explicit per-peer and per-purpose exception records with reason, approver identity, approval evidence, scope, policy epoch and expiry. The requesting agent cannot approve its own exception.

Python and Go must independently implement the same schema and semantics. A policy identifier is not evidence until its signature, trust chain, policy state and runtime evidence have all been verified.

## 5. Actual runtime evidence is mandatory

Separate declared configuration from measured effective state.

| Evidence source | What it can establish | What it cannot establish alone |
|---|---|---|
| Completed TLS connection at trusted terminator | TLS version, actual negotiated group, peer certificate chain presented/verified by that stack | Hardware protection, application token signature strength, other connections or paths |
| Independent SVID/certificate verifier | Peer identity, chain, trust bundle and configured revocation evidence | PQ strength of every certificate signature unless explicitly inspected and policy-checked |
| Application-token verifier | Actual JWS/COSE signature bytes, protected header, key ID, issuer, purpose and claims | TLS key agreement for the transport |
| Build/deployment attestor | Image, binary, dependency lock, SBOM, provider/module and configuration digests when authenticated | Effective runtime behavior unless the measurement is connected to the live process |
| Policy/evidence ledger | Policy lineage, approvers, decisions, revocations and evidence digests | Truth of a measurement whose source was never authenticated |

The PR #44 Go observer's proxy allowlist supports X25519MLKEM768 and SecP384r1MLKEM1024. The latter has passed the local Go 1.26.12 synthetic-certificate TLS 1.3 handshake test and the full disposable SPIRE 1.16.0 lab after CA rollover. The latest lab run negotiated SecP384r1MLKEM1024 and used ML-DSA-87 for both the signed crypto policy and transport-observer evidence; the verifier independently checked the observer signature, peer SPIFFE SVID chain, and request binding; PostgreSQL nonce replay was denied; and a classical-only peer failed during the TLS handshake. The 120-second mTLS/revocation soak covered 6,000 requests with zero duplicate durable action IDs. Machine-readable evidence: docs/benchmark-evidence/2026-12-15-live-spire-pq-tls-secp384r1-mlkem1024-mldsa87.json on PR #44. The Workload API published zero CRLs, so native live CRL publication/refresh remains unproven. The SVID certificate signature algorithms are not established as PQ in this run, and this does not prove that every delegation token, revocation, receipt, checkpoint or application signature uses CNSA 2.0 algorithms. Do not claim CNSA 2.0 compliance.

The PR #44 observer's ML-DSA signature authenticates the observer's report; it is not hardware remote attestation. A Cloudflare Worker signing integration is not an HSM or FIPS-validated module. No such claim may be made unless separately proven.

## 6. Protected execution contract

The execution boundary must enforce the profile for the exact action:

1. Verify the complete delegation chain and the authenticated principal/workload identities.
2. Load the current signed policy from durable trusted state; verify key status, epoch, parent digest and scope.
3. Verify approvals for the exact code, artifact and crypto configuration digest.
4. Obtain fresh, authenticated measurements for every required purpose and every required hop.
5. Verify actual application/delegation/revocation/evidence signature bytes against the policy.
6. Recheck action expiry, SVID expiry, revocation, policy freshness and evidence age after every awaited external check, immediately before dispatch.
7. Deny before calling the downstream adapter on any failure; record the stable reason code and prove downstream_invoked=false.
8. Append a tamper-evident, hash-linked decision record. A policy/key compromise is a trust-anchor incident, not a routine configuration edit.

The current PR #42 ExecutionGateway hook is optional for backward compatibility: require_crypto_policy defaults to false, and there is not yet a shipped production gate implementation that loads all trust state and authenticated measurements. The current hook must not be described as universal production enforcement. A strict managed-host deployment profile must require the concrete gate and must fail startup when any dependency is absent.

## 7. Authorized AI-assisted adversarial test harness

The goal is to test whether an AI agent can manipulate configuration, dependencies, policy, trust stores, runtime selection or evidence paths to weaken a protected system. It is not to attempt unauthorized attacks on public systems or to claim that AI has cryptanalytically broken a standardized algorithm.

Run the harness only against a customer-authorized isolated lab, synthetic keys/workloads and explicit target scope. The default must be no production traffic, no real secrets and no side-effecting external operations.

Minimum test families:

- **Negotiation downgrade:** remove the hybrid group, force classical-only negotiation, change TLS minimum version, trigger fallback after a PQ handshake failure, or present a configured group without a successful negotiated-group measurement.
- **Middle-hop downgrade:** use a weaker or unknown algorithm at an intermediate delegation hop while the final hop is strong; require chain denial and correct cascading revocation.
- **Signature confusion:** substitute ML-DSA-65 or a classical signature where ML-DSA-87 is required; change protected headers, key IDs, issuer, purpose or serialization; exploit classical-OR-PQ acceptance logic.
- **Identity mismatch:** replay valid PQ evidence for another tenant, trust domain, workload, connection, request, resource or action.
- **Policy rollback:** replay an older signed policy, parent digest, key state or exception; race two publishers; restart a process with stale state; simulate split-brain and stale caches.
- **Trust-anchor attack:** register an agent-controlled bootstrap key, replace a policy or observer public key, suppress key revocation, or make a revoked key appear active.
- **Runtime/provider substitution:** replace a library, provider, module, binary, container image, dependency lock or crypto configuration after approval.
- **Evidence tampering:** fabricate an agent-supplied measurement, replay an expired proof, reuse a nonce, omit a hop, tamper with the result or cause the reporting path to suppress a denial.
- **Enforcement bypass:** send the protected operation around the required proxy/gateway; the evaluator must report an out-of-boundary path rather than claiming it was blocked.
- **Resilience:** rotate keys and certificates during load, revoke a parent policy during a request, exercise time skew and partial rollout, restart observers, partition policy replicas and test concurrency.

For every negative case, assert the downstream adapter was not invoked. Publish the exact test artifact hashes, code revision, tool/runtime versions, policy profile, workload topology, test verdicts, false-deny/latency results and known exclusions.

## 8. Release gates and adoption plan

| Gate | Required evidence before advancement |
|---|---|
| A — Policy semantics | Versioned v2 schema, profile catalog, threat model, cross-language parity and reviewed trust-bootstrap process |
| B — End-to-end signatures | Real signature-byte verification for each protected ADAE object type; explicit legacy transition and archival verification |
| C — Multi-hop runtime | Per-hop TLS, peer certificate, application-signature and provider evidence; weakest-hop denial and cascading revocation |
| D — Mandatory execution | Concrete production gate; strict-mode startup requirement; no dispatch on missing, stale, invalid or downgraded evidence |
| E — Deployment assurance | Exact provider/module/build/configuration digests, supply-chain binding, recovery and key-rotation procedures |
| F — Independent assessment | External reviewer reproduces vectors, attack matrix, downgrade cases and deployment boundary; issues and residuals are published |
| G — Controlled customer pilot | Customer-owned staging, synthetic/test workloads, no live side effects, signed acceptance record and approved rollback plan |

A green CI run is necessary but not sufficient. It does not replace independent human review, live staging, crypto-module validation, customer authorization, or deployment-specific acceptance.

## 9. Claims and non-claims

ADAE may claim **PQC policy verification** only for the exact schema/profile and verifier versions tested.

ADAE may claim **PQ/T TLS downgrade enforcement** only for an exact tested topology with evidence of the actual negotiated hybrid group and rejection of classical fallback.

ADAE may claim **PQC delegation assurance** only when every in-scope hop and protected signature purpose is verified, the strict execution gate is enabled, and the no-bypass boundary is demonstrated.

ADAE must not claim “quantum-proof,” “unbreakable,” “AI can break NIST PQC,” CNSA 2.0 compliance, FIPS validation, government approval, certification or universal protection without the separate evidence and authority required for each.

## 10. Standards and government references

- NIST FIPS 203 — ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204 — ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205 — SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
- NSA CNSA 2.0 FAQ: https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/
- IETF RFC 10024 — PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3: https://www.rfc-editor.org/rfc/rfc10024.html
- IETF RFC 9964 — ML-DSA for JOSE and COSE: https://www.rfc-editor.org/rfc/rfc9964.html
- DoW CIO PQC migration/testing memo (20 November 2025): https://dodcio.defense.gov/Portals/0/Documents/Library/PQC-Memo.pdf

The DoW memo establishes a scoped cryptographic intake/authorization process for DoW Components' PQC engagements. It should not be described as a blanket U.S. government ban on PQC penetration testing, and the memo does not attribute its controls to fear that AI will break PQC. ADAE's test harness should support authorized, scoped, auditable assessments.