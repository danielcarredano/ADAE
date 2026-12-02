# Standards Alignment

> **Alignment, not certification.** This document maps ADAE's design and code to public standards so that reviewers can find the relevant controls quickly. ADAE has **not** been certified, validated, assessed or authorised against any of these standards, and no third party has reviewed this mapping. Where ADAE only partly meets a standard, or does not meet it, this document says so. Controls in NIST SP 800-53 are implemented by *systems*, not libraries: ADAE can support a control in a customer's system, but the customer's authorisation boundary determines whether the control is met.

Status words used below:

- **Implements**: the code on `main` does this and has tests.
- **Supports**: ADAE provides a mechanism; the deployer must configure or operate it.
- **Partial**: some of the requirement is met; the gap is stated.
- **Gap**: not implemented. "In progress" means active work on the `hardening/v1-core` branch, not yet merged.

See [`threat-model.md`](threat-model.md) for the residual risks referenced as R1–R13.

## 1. NIST SP 800-207 — Zero Trust Architecture

| SP 800-207 concept | ADAE mapping | Status |
|---|---|---|
| Policy Decision Point (Policy Engine + Policy Administrator) | `PostgresMcpAuthorizationBackend.authorize_action` decides each request from verified identity, delegation chain, tenant policy, trust anchors, revocation and budgets | Implements |
| Policy Enforcement Point | MCP resource server (`mcp_server.py`) and the execution gateway (`ExecutionGateway`, `adae_execute_action`), which re-verifies the receipt immediately before a side effect | Implements (the downstream system must still honour the receipt) |
| Tenet 3: access granted per session / per request | Authorization, revocation and budget checks run per request inside one database transaction, not per connection | Implements for delegation revocation; key/identity revocation is a gap (R5) |
| Tenet 4: dynamic policy | Principal capability policy and trust-anchor state are read from the database on each request | Implements |
| Tenet 6: strict authentication and authorization before access | Fixed-issuer OIDC, JWT-SVID, RFC 9421, delegation chain verification | Partial: bearer tokens are not sender-constrained (R1) |
| Tenet 7: collect information to improve security posture | Hash-linked audit events, action receipts, execution outcome events, offline evidence verification | Partial: evidence is not yet signed or externally anchored (R3) |
| Continuous diagnostics / threat intelligence feeds | Not provided | Gap (deployment responsibility) |

## 2. NIST SP 800-63-4 — Digital Identity Guidelines

SP 800-63-4 is written for human digital identity. ADAE deals with workloads and AI agents acting for organisations and people, so the mapping is by analogy and concerns the **federation** volume (SP 800-63C-4) most.

| SP 800-63-4 topic | ADAE mapping | Status |
|---|---|---|
| Federation assertions (800-63C): audience restriction, expiry, signature, issuer trust established out of band | OIDC verifier: fixed issuer, pinned JWKS, exact audience/resource, expiry, asymmetric algorithms only; delegation chains: out-of-band root keys, `audience` at every hop | Implements |
| Bound authenticators / holder-of-key assertions (FAL3-style) | Would require proof of possession of the final `delegatee_signing_key` or a key-bound token | Gap (R1) |
| Identity proofing (800-63A) and assurance levels for the human/organisation behind a root | Out of scope; ADAE consumes the result as a trust anchor approved by two people | Not applicable / deployment responsibility |
| Authenticator lifecycle, revocation | Trust-anchor lifecycle (propose, proof-of-possession, independent approval, rotation overlap, suspension, signed revocation) | Implements for trust anchors |

ADAE does not claim any IAL, AAL or FAL.

## 3. NIST SP 800-53 Rev. 5 — selected controls

"Supports" means ADAE provides a mechanism a system owner can cite as part of their implementation of the control.

| Control | Title | ADAE mechanism | Status |
|---|---|---|---|
| AC-3 | Access Enforcement | Per-request authorization in the PDP; enforcement at the execution gateway | Supports |
| AC-3(7) | Role-Based Access Control | Tenant principal capability policy | Partial (capability, not role, model) |
| AC-4 | Information Flow Enforcement | Audience restriction per hop; relay policy in cross-layer binding | Partial (binding not on default path, R2) |
| AC-5 | Separation of Duties | Two-person trust-anchor approval; separate revocation-authority keys | Supports |
| AC-6 | Least Privilege | Monotonic attenuation of actions, resources, audience, validity, hops, calls, spend; DB grants to `service_role` only; least-privilege KMS key policy template | Supports |
| AC-6(9) | Log Use of Privileged Functions | Audit events on trust-anchor and revocation operations | Supports |
| AC-12 | Session Termination | Revocation takes effect per request, regardless of connection lifetime | Partial (R5) |
| AU-2 / AU-3 | Event Logging / Content of Audit Records | Action receipts and outcome events carry tenant, principal, client, executor, digests and timestamps | Supports |
| AU-9 | Protection of Audit Information | Append-only triggers; hash-linked events | Partial: protects against the application role, not the operator (R3) |
| AU-9(3) | Cryptographic Protection | Hash chains today; signed receipts and witnessed checkpoints planned | Gap (R3) |
| AU-10 | Non-repudiation | Ed25519-signed delegations; dual-signature responsibility records | Partial (responsibility records not required at acceptance, R11) |
| IA-2 / IA-9 | Identification and Authentication (Users / Services) | OIDC users; SPIFFE JWT-SVID workloads; RFC 9421 executor signatures bound to SPIFFE ID | Supports |
| IA-5 | Authenticator Management | Trust-anchor lifecycle; KMS-held keys; rotation by new key and overlap | Supports |
| IA-5(2) | Public Key-Based Authentication | Ed25519 trust anchors with RFC 7638 thumbprints and proof-of-possession | Supports |
| SC-8 | Transmission Confidentiality and Integrity | Requires TLS; RFC 9421 for message integrity; `verify-full` to the database | Supports (TLS is the host's) |
| SC-12 / SC-13 | Cryptographic Key Establishment / Protection | Ed25519 (RFC 8032), SHA-256; optional AWS KMS. **FIPS 140-3:** use a FIPS-validated module (for example AWS KMS) for signing if required; the default Python `cryptography` build is not a FIPS-validated configuration | Supports |
| SC-23 | Session Authenticity | One-time nonces, short signature windows, JTI uniqueness | Supports |
| SI-7 | Software, Firmware and Information Integrity | Signed delegations; JCS digests; Merkle proofs; signed, attested releases | Partial (R3) |
| SI-10 | Information Input Validation | Strict JSON parsing, exact field sets, canonical encodings | Implements |
| SR-4 / SR-11 | Provenance / Component Authenticity | SLSA build provenance, Sigstore signatures, CycloneDX SBOM per release (`release.yml`) | Supports (after the first release) |

## 4. IETF RFCs

| Specification | Relationship | Status |
|---|---|---|
| RFC 8785 JSON Canonicalization Scheme (Informational) | All signed and hashed JSON | Implements (via pinned `jcs` 0.3.0 plus a strict input profile) |
| RFC 8032 / RFC 8037 EdDSA and OKP JWK | Ed25519 signatures and keys | Implements |
| RFC 7638 JWK Thumbprint | Trust-anchor key identity | Implements |
| RFC 9421 HTTP Message Signatures | Executor request signing (method, authority, target URI, Content-Type, Content-Digest; nonce, tag, created/expires) | Implements (via `http-message-signatures` 3.0.0) |
| RFC 8693 OAuth 2.0 Token Exchange | Parses `act` / `may_act` from already-verified claims; nested actors kept for audit only, as the RFC requires | Partial (parser only; ADAE is not a token-exchange server) |
| RFC 8705 OAuth mTLS (certificate-bound tokens) | Would sender-constrain access tokens | Gap (R1) |
| RFC 9449 OAuth DPoP | Would sender-constrain access tokens | Gap (R1) |
| RFC 9068 JWT access tokens | OIDC verifier | Partial (`typ: JWT` also accepted, L3) |
| RFC 9728 OAuth Protected Resource Metadata | Published by the MCP server | Implements (via MCP SDK) |
| RFC 9162 Certificate Transparency 2.0 (Merkle trees) | Leaf/node hashing, inclusion and consistency proofs | Implements (library); log not written on acceptance (R3) |

## 5. Workload identity: SPIFFE and IETF WIMSE

| Specification | Relationship | Status |
|---|---|---|
| SPIFFE ID, JWT-SVID, trust bundle | SPIFFE ID grammar; JWT-SVID validation against an authenticated bundle; `use=jwt-svid`; no header-driven key discovery | Implements (RSA, ECDSA, RSA-PSS; not ML-DSA) |
| X.509-SVID / mTLS | Peer SPIFFE ID supplied by the host TLS adapter to cross-layer binding | Supports (library, R2) |
| IETF WIMSE drafts (architecture, identifier, workload credentials, workload proof token) | Design alignment target for dual-layer binding and workload proof | Alignment target only. These are Internet-Drafts that may change; ADAE claims no WIMSE conformance and will version any wire adapter to an exact draft |

## 6. Transparency and provenance

| Specification | Relationship | Status |
|---|---|---|
| IETF SCITT architecture draft (Supply Chain Integrity, Transparency and Trust) | Conceptual target for independent provenance: signed statements, transparency service, receipts | Alignment target only; ADAE does not issue SCITT signed statements or receipts |
| C2SP `signed-note`, `tlog-checkpoint`, `tlog-cosignature` | Target format for checkpoints and witness cosignatures | Gap: current checkpoint format is bespoke JSON (L7, R3) |
| C2SP `tlog-tiles` | Possible serving format for the log | Not started |
| SLSA v1 build provenance; Sigstore; CycloneDX | Release artifacts of this repository | Supports (from the first tagged release) |
| OpenSSF Scorecard | Repository posture | Workflow added; score published after first run |

## 7. Other U.S. federal expectations (informative)

- **NIST SP 800-218 (SSDF) / CISA Secure Software Development Attestation:** the repository practices in `SECURITY.md`, `CONTRIBUTING.md` and `.github/` support PO, PS and RV practices. No attestation form has been signed.
- **OMB M-22-18 / M-23-16:** each release is planned to carry an SBOM and signed provenance.
- **FedRAMP:** ADAE is a library and schema, not a hosted service. Any hosted deployment sits in the deployer's authorisation boundary.

## 8. How to challenge this mapping

If you believe a row overstates what ADAE does, please open an issue (or a private advisory if it has security impact; see `SECURITY.md`). Overstated claims are treated as bugs.
