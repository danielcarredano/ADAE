# Standards Alignment

> **Alignment, not certification.** This document maps the ADAE 0.21 integration candidate to relevant public standards so reviewers can find the implementation boundaries. ADAE has not been certified, assessed, validated or authorized against these standards. Workload identity controls and NIST security controls are implemented by deployed systems, not by a library alone. A customer's authorization boundary, configuration, operators and evidence determine whether a system meets a requirement.

The status labels below describe the reference implementation: **Implements** means code and tests exist for the stated function; **Supports** means an integration mechanism exists but the deployer must configure or operate it; **Partial** means a material condition or gap remains; **Gap** means the candidate does not implement it. These labels are not third-party assessments.

See the [ADAE 0.21 protocol profile](protocol-profile-adae-021-v1.md) for normative protocol requirements and the [threat model](threat-model.md) for residual risks R1–R9.

For row-by-row control tables (SP 800-207 tenets, SP 800-53 Rev. 5, NIST AI RMF and NIST's agent identity design tenets) with Supported / Partial / Customer responsibility / Not covered labels, see the [compliance mapping](compliance-mapping.md).

## 1. NIST SP 800-207 — Zero Trust Architecture

| Concept | ADAE mapping | Status |
|---|---|---|
| Policy Decision Point | Tenant-scoped request verification, delegation policy, trust anchors, revocation state and budgets | Implements |
| Policy Enforcement Point | Hardened acceptance path and execution gateway; downstream executor rechecks accepted claims | Supports; the downstream system must honor the accepted receipt/claim |
| Per-session/per-request authorization | Each accepted action rechecks identity, scope, nonce, budgets, expiry and current revocation epoch | Implements |
| Dynamic policy | Root-key status, revocation and tenant policy are resolved from trusted ledger state | Implements |
| Strong authentication before access | Workload identity, application token, cross-layer binding and terminal delegatee proof-of-possession | Supports; mTLS/SPIFFE and token-binding policy must be configured |
| Continuous diagnostics | Signed receipts, revocation history, Merkle log, checkpoint and offline evidence verifier | Supports; monitoring and witness operation belong to the deployer |

## 2. NIST SP 800-63-4 — Digital Identity Guidelines

SP 800-63-4 is primarily about human digital identity. ADAE authenticates agent/workload identities and organizational trust anchors, so the mapping is limited and mostly analogous to federation and holder-of-key concepts in SP 800-63C-4.

| Topic | ADAE mapping | Status |
|---|---|---|
| Federation assertion validation | Fixed issuer, trusted verification keys, exact audience, expiry and claim checks for OAuth/JWT-SVID | Supports |
| Holder-of-key / sender constraint | Terminal delegatee Ed25519 proof-of-possession; optional RFC 8705 certificate-bound token confirmation | Implements in the 0.21 bound-request profile when configured |
| Workload identity | SPIFFE IDs, X.509-SVID/JWT-SVID and trust-domain mapping | Supports; customer SPIRE authority/bundle operations remain deployment work |
| Human identity proofing | Identity proofing of the human or legal organization behind a root key | Out of scope; supplied by the customer's identity and governance process |
| Assurance levels | IAL/AAL/FAL determinations | Not claimed |

ADAE does not claim any IAL, AAL or FAL.

## 3. NIST SP 800-53 Rev. 5 — selected controls

| Control | ADAE mechanism | Status / qualification |
|---|---|---|
| AC-3 Access Enforcement | Single hardened request/acceptance path and execution gateway | Supports; deployed executor must enforce the result |
| AC-4 Information Flow Enforcement | Per-hop action/resource/audience attenuation and cross-layer binding | Implements in the configured 0.21 request profile |
| AC-5 Separation of Duties | Two-person trust-anchor lifecycle and two-party cross-organization statements | Supports; organization procedures must preserve separation |
| AC-6 Least Privilege | Monotonic scope/time/call/spend/hop attenuation, bounded chain depth, scoped revocation authority and DB grants | Implements in the reference path |
| AC-12 Session Termination | Per-request revocation checks plus optional connection revocation guard | Partial; enable and stage-test keep-alive/HTTP2 closure |
| AU-2 / AU-3 Event Logging | Signed action receipts, timestamps, tenant/principal/action/delegation digests | Supports |
| AU-9 Protection of Audit Information | Append-only application controls, Merkle log, independent witness-cosigned checkpoints | Supports; cannot prevent malicious superuser/host compromise |
| AU-9(3) Cryptographic Protection | Ed25519 receipts, checkpoint signatures, witness quorum and offline verification | Implements in the configured evidence path |
| AU-10 Non-repudiation | Signed delegation hops and COSE_Sign statements with two organization signatures | Supports; legal interpretation is not established |
| IA-2 / IA-9 Identification and Authentication | OAuth/OIDC, SPIFFE workload identity, mTLS and delegatee proof-of-possession | Supports; customer policy and identity provider validation are required |
| IA-5 Authenticator Management | Trust-anchor lifecycle, revocation, rotation interfaces and external signer abstraction | Supports; customer key custody requires staging validation |
| SC-8 Transmission Confidentiality and Integrity | TLS, mTLS and RFC 9421 request signatures where configured; TLS database connection | Supports; host/deployer owns TLS policy |
| SC-12 / SC-13 Key Protection / Cryptography | Ed25519, SHA-256, JCS and signer abstraction with optional AWS KMS integration | Supports; FIPS 140-3 status depends on the actual validated cryptographic module and configuration |
| SC-23 Session Authenticity | Nonces, proof JTI replay protection, request digest and request-bound proof | Implements |
| SI-7 Software and Information Integrity | Signed envelope digests, signed receipts, Merkle inclusion/consistency and checkpoint witnesses | Supports; witness diversity and release verification are operational |
| SI-10 Input Validation | Strict JSON parsing, exact fields, canonical encodings, bounded input/chain limits | Implements |
| SR-4 / SR-11 Supply Chain | Dependency audit, SBOM, pinned CI actions and release provenance/signature workflows | Supports; validate each published artifact |

## 4. IETF and workload-identity standards

| Specification | ADAE relationship | Status |
|---|---|---|
| RFC 8785 — JSON Canonicalization Scheme | Canonical JSON for signed delegation, request proofs, receipts and digest construction | Implements in the defined JCS input profiles |
| RFC 8032 — EdDSA/Ed25519 | Delegation, delegatee proof, receipt and witness signature primitives | Implements |
| RFC 7515 — JSON Web Signature | Delegatee proof and action receipt compact JWS formats | Implements in the defined ADAE profiles |
| RFC 8705 — OAuth mTLS | Certificate-bound access-token confirmation and TLS peer thumbprint binding | Supports; deployer must issue/require bound tokens |
| RFC 9421 — HTTP Message Signatures | Request integrity and executor/delegatee message binding | Supports in the configured HTTP request profile |
| RFC 8693 — OAuth Token Exchange | Architectural reference for delegation/token exchange | Alignment reference; not a claim of full token-exchange server implementation |
| RFC 9162 / RFC 6962 — Certificate Transparency | Merkle tree hashing, inclusion proofs and consistency proofs | Implements the relevant transparency tree algorithms; this is not a CT log service certification |
| RFC 9052 — COSE Structures | COSE_Sign structure for two-organization responsibility statements | Implements the defined statement profile |
| SPIFFE specifications | SPIFFE IDs, X.509-SVID/JWT-SVID workload identity and trust bundles | Supports; customer SPIRE/CRL/rotation operations require staging |
| C2SP `tlog` / `tlog-witness` formats | Signed tree checkpoints and independent witness cosignatures | Implements the configured checkpoint/witness profile |
| RFC 9449 — OAuth DPoP | Potential additional application-token binding | Gap; ADAE's current delegatee PoP and mTLS confirmation are distinct mechanisms |

WIMSE working-group documents are Internet-Drafts and can change. ADAE treats them as possible adapter targets, not finalized dependencies or claims of conformance.

### 4.1 WIMSE and agent-workload standards snapshot (2026-12-02)

The IETF WIMSE Working Group has active Internet-Drafts covering agent identity management, workload identity architecture and identifiers, mutual TLS, workload credentials, and workload proof tokens. These are evolving Working Group drafts, not final RFCs. The exact versions visible in the Datatracker on 2026-12-02 were:

| Document | Datatracker version/date | ADAE relationship |
|---|---|---|
| [WIMSE Agent Identity Management Strategy (AIMS)](https://datatracker.ietf.org/doc/draft-ietf-wimse-aims/) | `-01`, 2026-11-02; WG document, Informational intent | Treat as the agent-identity and governance requirements context. ADAE should consume WIMSE/OAuth identity mechanisms rather than define a competing agent identifier. |
| [WIMSE Architecture](https://datatracker.ietf.org/doc/draft-ietf-wimse-arch/) | `-09`, 2026-11-16; WG document | Map ADAE's network/application split to the workload architecture and its trust boundaries. |
| [WIMSE Identifiers](https://datatracker.ietf.org/doc/draft-ietf-wimse-identifier/) | `-04`, 2026-10-23; WG document | Keep workload identity and delegation authority distinct. SPIFFE IDs remain one supported source of workload identity, not a substitute for the application delegation chain. |
| [WIMSE Mutual TLS](https://datatracker.ietf.org/doc/draft-ietf-wimse-mutual-tls/) | `-03`, 2026-10-24; WG document | Interoperability target for authenticated workload transport. ADAE's Go verifier does not yet implement the WIMSE mTLS profile. |
| [WIMSE Workload Credentials](https://datatracker.ietf.org/doc/draft-ietf-wimse-workload-creds/) | `-03`, 2026-10-30; WG document | Adapter target for credential acquisition and lifecycle. ADAE should bind credentials to delegation evidence at the relying-party boundary. |
| [WIMSE Workload Proof Tokens (WPT)](https://datatracker.ietf.org/doc/draft-ietf-wimse-wpt/) | `-02`, 2026-08-27; WG document | Future proof-of-possession interoperability target; no WPT conformance claim is made by this candidate. |

Two adjacent individual submissions are especially relevant to ADAE's multi-hop and evidence model, but they are **not WIMSE Working Group-adopted documents** and must not be described as IETF-endorsed standards:

| Individual Internet-Draft | Datatracker version/date | Comparison point |
|---|---|---|
| [Agent Delegation Chain in WIMSE](https://datatracker.ietf.org/doc/draft-asor-wimse-agent-delegation-chain/) | `-03`, 2026-10-27; individual submission | Defines a related approach to parent-bound, multi-hop attenuation, depth/expiry bounds and offline verification. ADAE should map semantics and vectors against it before asserting interoperability or claiming novelty. |
| [Authenticated Provenance for WIMSE Delegation Chains](https://datatracker.ietf.org/doc/draft-reddy-wimse-aggregate-signatures/) | `-01`, 2026-09-28; individual submission | Explores per-hop message digests and aggregate signatures for detecting omitted/modified hops. ADAE's receipts and provenance commitments are adjacent but are not automatically wire-compatible. |

**Positioning rule:** ADAE should be an implementation, enforcement and assurance layer that complements WIMSE, SPIFFE/SPIRE and OAuth. It should reuse standard identity, credential, proof-of-possession and signing mechanisms where suitable; publish explicit mappings and test adapters; and avoid inventing a parallel identity namespace or proprietary cryptography. A draft's presence in Datatracker is evidence of ongoing work, not evidence of consensus, adoption or endorsement.

### 4.2 ADAE 0.23 separately written Go implementation boundary

The experimental Go implementation in [`interop/go`](../interop/go/README.md) separately implements the ADAE `adae-delegation/1` signed-chain profile and the `adae-cross-layer-binding/1` identity-binding profile. It validates X.509-SVID and JWT-SVID credentials through the official go-spiffe SDK, checks that the peer SPIFFE ID and JWT-SVID subject agree, enforces a host-owned relay policy, checks that the terminal delegation principal equals the separately authenticated application principal, and compares a shared Python/Go canonical evidence vector. The package unit tests use local generated certificates and in-process bundle sources. In addition, `scripts/run_live_spire_independent_workloads.sh` now runs the Go server/client against the actual disposable SPIRE Workload API Unix socket with two distinct UID-attested workloads, and the successful run is recorded in `docs/benchmark-evidence/2026-12-02/live-spire-go-cross-layer-v1.json`. This is a live SPIRE integration test, but not a customer trust-domain or OAuth integration. The Go module is **not** a WIMSE implementation or a claim of WIMSE conformance. It still does not independently enforce ADAE cascading-revocation state, revocation freshness, atomic replay/budget consumption, receipts, transparency witness quorum, or cross-organization responsibility statements. Those remain follow-on work and must not be inferred from the Go test results.

## 5. Federal and regulated deployment expectations

ADAE can provide cryptographic delegation evidence, tenant-aware authorization and audit controls that may contribute to a customer's security architecture. It does not itself establish FedRAMP authorization, FedStart eligibility, FIPS validation, a NIST control implementation, CJIS compliance, or any other agency or sector certification. Such determinations require the full deployed system, approved cryptographic modules, customer controls, evidence, independent assessment and the relevant authorization authority.

## 6. Release and evidence

The repository's Apache-2.0 license, security policy, CI workflow, package metadata and conformance manifest are separate from the security of a deployed service. A reviewer should verify the exact commit and artifact hash, inspect the SBOM and provenance, reproduce the vector and test reports, and validate the configuration and external trust services used in the target environment.
