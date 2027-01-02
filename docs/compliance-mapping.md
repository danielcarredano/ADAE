# ADAE compliance mapping (aligned with, not compliant)

> **Read this first.**
> - This is **not a certification, attestation, authorization or compliance claim**. It maps ADAE features to public NIST publications so reviewers can see where ADAE is aligned with them and where it stops.
> - ADAE is **alpha** software. It has **not been independently audited** or assessed by any third party ([threat model R8](threat-model.md#7-residual-risks)).
> - NIST controls and tenets are met by a deployed system and the organization operating it, never by a library alone. The labels below describe the ADAE reference implementation only.
> - Use the wording "aligned with". Do not describe ADAE as "compliant" with, "certified" against, or "required" by any of these documents.

**Version:** v0.21 draft, 2026-12-15. **Companion documents:** [standards alignment](standards-alignment.md) (narrative and IETF mapping), [specification overview](SPEC.md), [threat model](threat-model.md).

## Labels

| Label | Meaning |
|---|---|
| **Supported** | ADAE has code and tests for this function in its reference path. The deployer still configures and operates it. |
| **Partial** | ADAE covers part of the requirement; a material gap or deployment dependency remains (stated in the row). |
| **Customer responsibility** | Outside ADAE's scope. The deploying organization provides it; ADAE may consume or record the result. |
| **Not covered** | Neither ADAE nor its integration points address this. |

## 1. NIST SP 800-207 Zero Trust Architecture: tenets (§2.1)

| # | Tenet (paraphrased) | ADAE mechanism | Status |
|---|---|---|---|
| 1 | All data sources and computing services are resources | Each protected tool call is identified by action, resource and audience and authorized individually | Partial: ADAE does not inventory or classify enterprise resources |
| 2 | All communication is secured regardless of network location | SPIFFE X.509-SVID mTLS, JWT-SVID, RFC 9421 request signatures, TLS to PostgreSQL | Partial: available when configured; TLS policy and termination belong to the host |
| 3 | Access is granted per session | Every action is accepted once, with a one-time nonce and receipt; the receipt is claimed once at execution | Supported |
| 4 | Access is determined by dynamic policy | Identity, delegation scope, tenant policy, budgets and current revocation epoch are evaluated per request from ledger state | Partial: no device posture, behavioral or environmental attributes |
| 5 | The enterprise monitors the integrity and security posture of its assets | ADAE emits signed receipts and revocation history usable as inputs | Customer responsibility |
| 6 | Authentication and authorization are dynamic and strictly enforced before access | Fail-closed acceptance path plus revocation and binding recheck at the execution gateway | Supported: the protected tool must be reachable only through the gateway |
| 7 | The enterprise collects state information to improve its security posture | Signed receipts, Merkle log, checkpoints, offline verifier | Partial: analytics, SIEM integration and posture improvement are the customer's |

## 2. NIST SP 800-53 Rev. 5: selected controls

| Control | ADAE mechanism | Status |
|---|---|---|
| **AC-3** Access Enforcement | Hardened acceptance path ([0.21 profile §4](protocol-profile-adae-021-v1.md#4-request-acceptance-and-one-time-execution)) and execution gateway ([execution enforcement](execution-enforcement-v1.md)) | Supported: downstream tools must route through the gateway |
| **AC-6** Least Privilege | Monotonic attenuation of action, resource, audience, validity, hop, call and spend; bounded chain depth; scoped revocation authority; restricted database grants | Supported: the customer defines what least privilege means for each agent |
| **AU-2** Event Logging | Authorization, revocation, acknowledgement and execution events are recorded with signed receipts and hash-linked events | Partial: selecting organization-wide event types and logging policy is the customer's |
| **AU-3** Content of Audit Records | Receipts and evidence carry tenant, principal, action, resource, delegation digests, timestamps and outcome | Supported for ADAE-mediated actions |
| **AU-9** Protection of Audit Information | Append-only tables, signed receipts, Merkle log, witness-cosigned checkpoints, offline verification | Partial: a malicious database superuser or host can still rewrite local storage (R2); witnesses in the lab are synthetic, and independently operated witnesses are not established (R1) |
| **AU-10** Non-repudiation | Signed delegation hops; dual-signed cross-organization responsibility statements | Partial: depends on customer key custody; signatures do not establish legal liability (R6) |
| **IA-2** Identification and Authentication (Organizational Users) | ADAE consumes verified OAuth/OIDC tokens through a host-supplied verifier | Customer responsibility: human authentication, MFA and the identity provider are the customer's |
| **IA-3** Device Identification and Authentication | Workload identification through SPIFFE X.509-SVID over mTLS | Partial: identifies workloads, not hardware devices; SPIRE attestation and operation are the customer's |
| **IA-9** Service Identification and Authentication | SPIFFE X.509-SVID/JWT-SVID verification, mTLS peer checks, cross-layer binding | Supported: customer operates SPIRE and trust bundles (R7) |
| **SC-8** Transmission Confidentiality and Integrity | mTLS, RFC 9421 message signatures, TLS database connections | Partial: TLS configuration, ciphers and termination are host-owned |
| **SC-23** Session Authenticity | Nonces, proof JTI replay protection, request digest, request-bound delegatee proof-of-possession | Supported |
| **SI-7** Software, Firmware, and Information Integrity | Integrity of authorization records via signed digests, receipts and Merkle proofs; ADAE releases ship an SBOM, Sigstore bundles and build provenance | Partial: runtime integrity of the deployed host and its software is the customer's |

FIPS 140-3 validation, FedRAMP authorization, CJIS and similar determinations are **not claimed** ([standards alignment §5](standards-alignment.md#5-federal-and-regulated-deployment-expectations)).

## 3. NIST AI Risk Management Framework (AI RMF 1.0): functions

ADAE is an authorization and evidence layer for agent tool calls. It does not evaluate AI models.

| Function | Where ADAE helps | Status |
|---|---|---|
| **GOVERN** | Signed delegation from an accountable root authority; versioned policy identifiers; responsibility records per hop; two-person trust-anchor lifecycle | Partial: AI governance policies, roles, accountability structures and risk tolerance are the customer's |
| **MAP** | Delegation scopes document which agent may do what, for whom, within which limits | Customer responsibility: context, intended use, impact and risk identification are the customer's |
| **MEASURE** | Published adversarial conformance vectors and a red-team harness test the authorization layer | Partial: measuring model validity, robustness, bias or other trustworthiness characteristics is not covered |
| **MANAGE** | Revocation that cascades through the chain and is rechecked before execution; call and spend ceilings; fail-closed denials; offline evidence for incident review | Partial: risk prioritization, response plans and decommissioning decisions are the customer's |

## 4. NIST agent identity design tenets (NIST blog proposal, 27 Oct 2026)

Source: NIST Cybersecurity Insights blog, "[Design Tenets for Agent Identity Management Systems](https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems)" (Booth, Fisher, Galluzzo, Clancy; October 27, 2026). NIST describes these as an initial, proposed set of tenets, not a standard or requirement.

| # | Tenet | ADAE mechanism | Status |
|---|---|---|---|
| 01 | Distinct agent identification | SPIFFE workload identities and delegation principals distinct from human root authorities | Partial: agent identity lifecycle management is the customer's |
| 02 | Agent linking, delegation and attenuation | Signed chain from the root authority to the terminal agent; each hop can only narrow authority | Supported for linking and attenuation; privacy-preserving or pseudonymous consumer flows are not covered |
| 03 | Least and zero standing privilege | Time-bounded, scoped delegations with call and spend ceilings; nothing is usable outside its validity window | Partial: zero standing privilege across the environment and separation of duties beyond ADAE's trust-anchor workflow are the customer's |
| 04 | Short-lived, dynamic and revocable authorization | Per-call authorization, validity windows, delegatee proof-of-possession instead of reusable bearer grants, revocation rechecked at execution with a five-second freshness objective | Supported: anomaly-driven revocation triggers come from customer monitoring |
| 05 | Human-in-the-loop triggers | The backend contract allows host policy to require approvals; ADAE has no escalation workflow | Customer responsibility |
| 06 | Mandates and constraints | Signed delegation scope; experimental signed argument constraints (`adae-argument-constraints/1`) | Partial: argument constraints are experimental; outcome-level mandates are not expressed |
| 07 | Architectural separation of policy from reasoning | Enforcement runs outside the model; tenant and subject come from verified tokens, never tool arguments; callers cannot supply roots or policy | Supported: deployer must keep the tool unreachable except through ADAE |
| 08 | Deterministic access decisions | Verification and acceptance are deterministic; no probabilistic inputs are used | Supported |
| 09 | Continuous monitoring | ADAE emits receipts and revocation events usable by monitoring | Customer responsibility |
| 10 | Immutable evidence | Signed receipts, append-only records, Merkle log, witness checkpoints, offline verifier | Partial: independent witness operation and protection against a malicious database administrator are not established (R1, R2) |

## 5. Maintaining this mapping

Update this file when a profile, control path or residual risk changes. Each status must point to code, tests or a documented gap. A label here is the maintainer's reading and has not been reviewed by an assessor.
