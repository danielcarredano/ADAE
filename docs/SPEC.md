# ADAE specification overview

| | |
|---|---|
| **Document version** | v0.21 draft (tracks the 0.21 release line; repository version 0.21.2a1) |
| **Status** | Draft. Index and reading order for the normative profiles listed below. This file adds no new wire requirements. |
| **Maturity** | Alpha reference implementation. ADAE has **not** had an independent third-party security audit or protocol review ([threat model R8](threat-model.md#7-residual-risks)). |
| **Standards status** | ADAE is a project-specific protocol proposal. It is not an IETF standard or Working Group document, and it is not endorsed by SPIFFE/SPIRE, OpenID or NIST. |
| **License** | Apache-2.0 |

The key words MUST, MUST NOT, SHOULD and MAY in the linked profiles are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when they appear in all capitals.

## 1. What ADAE specifies

ADAE authorizes one AI-agent tool call at a time. A relying party (a policy enforcement point in front of a tool):

1. verifies a signed, attenuating, multi-hop **delegation chain** back to a tenant root key;
2. binds that chain to the **authenticated workload** that sent the request (SPIFFE X.509-SVID over mTLS and a JWT-SVID) and to a terminal **delegatee proof-of-possession**;
3. **atomically commits** the nonce, call count and spend for the action in the ledger;
4. **rechecks revocation** at the execution boundary before the tool runs; and
5. emits **offline-verifiable evidence**: a signed receipt, a transparency-log leaf and witness-cosigned checkpoints.

A successful request is the result of all five steps together, not of any one layer. Section 1 of the [0.21 composition profile](protocol-profile-adae-021-v1.md#1-scope-and-protocol-layers) states this requirement normatively.

## 2. Reading order

1. [ADAE 0.21 dual-layer attestation and cascading revocation profile](protocol-profile-adae-021-v1.md): the composition profile. Start here.
2. [Delegation profile `adae-delegation/1`](protocol-profile-adae-delegation-v1.md): the signed envelope, canonicalization, attenuation and the verification algorithm.
3. [Cross-layer binding profile `adae-cross-layer-binding/1`](cross-layer-binding-v1.md): workload identity to application principal binding.
4. [Ledger state machine](ledger-state-machine.md): accept, revoke and acknowledge, claim, complete, and reject transitions.
5. [Execution enforcement](execution-enforcement-v1.md): the receipt-claim-execute boundary.
6. [Threat model](threat-model.md): trust boundaries, STRIDE status and residual risks R1–R9.

## 3. Profile and data-format index

Each profile carries its own version identifier. An implementation MUST state which profiles and versions it supports.

### 3.1 Authorization and binding

| Concern | Identifier | Specification | Schema | Reference code |
|---|---|---|---|---|
| Signed delegation envelope | `adae-delegation/1` | [Delegation profile](protocol-profile-adae-delegation-v1.md) | [`delegation-envelope-v1.schema.json`](../schemas/delegation-envelope-v1.schema.json) | `ada_ledger.delegation` |
| Signed argument constraints (experimental companion) | `adae-argument-constraints/1` | [Argument-constraints profile](protocol-profile-adae-argument-constraints-v1.md) | [`adae-argument-constraints-v1.schema.json`](../schemas/adae-argument-constraints-v1.schema.json) | `ada_ledger.argument_constraints` |
| Cross-layer identity binding | `adae-cross-layer-binding/1` | [Cross-layer binding](cross-layer-binding-v1.md), [SPIRE Workload API](cross-layer-identity-and-spire-workload-api-v1.md) | [`cross-layer-binding-v1.schema.json`](../schemas/cross-layer-binding-v1.schema.json) | `ada_ledger.binding` |
| Hardened request | `adae-hardened-request/1` | [0.21 profile §4](protocol-profile-adae-021-v1.md#4-request-acceptance-and-one-time-execution) | — | `ada_ledger.request_path` |
| Caller binding (alpha, optional) | `adae-caller-binding/1` | [Caller binding](caller-binding-v1.md) | — | `ada_ledger.caller_binding` |
| Terminal delegatee proof | `adae-delegatee-pop/1` | [0.21 profile §2.4](protocol-profile-adae-021-v1.md#24-terminal-delegatee-proof-of-possession) | — | `ada_ledger.binding` |
| Request binding | `adae-request-binding/1` | [0.21 profile §1](protocol-profile-adae-021-v1.md#1-scope-and-protocol-layers) | — | `ada_ledger.binding` |
| HTTP message signatures | RFC 9421 profile | [0.21 profile §2.5](protocol-profile-adae-021-v1.md#25-http-message-signatures) | — | `ada_ledger.http_signatures` |
| MCP resource-server adapter | `adae-mcp-authorization/1` evidence | [MCP integration](mcp-integration-v1.md), [authorization engine](enterprise-authorization-engine-v1.md) | — | `ada_ledger.mcp_server`, `ada_ledger.enterprise_authorization` |
| AuthZEN evaluation boundary (partial) | AuthZEN 1.0 request/decision | [AuthZEN boundary](authzen-evaluation-boundary-v1.md) | — | `ada_ledger.authzen`, `ada_ledger.authzen_http` |

### 3.2 Revocation

| Concern | Identifier | Specification | Reference code |
|---|---|---|---|
| Signed revocation event | `ada-revocation/1` | [Revocation-event profile](revocation-event-conformance-v1.md) | `ada_ledger.trust`, `ada_ledger.revocation_graph` |
| Scoped revocation request | `adae-revocation-request/1` | [Revocation-request profile](revocation-request-conformance-v1.md) | `ada_ledger.revocation_authority` |
| Consumer acknowledgement and freshness | `adae-revocation-ack/1` | [Revocation delivery](revocation-delivery-v1.md), [freshness profile](revocation-freshness-conformance-v1.md) | `ada_ledger.revocation_delivery` |
| Durable epoch/event chain | `adae.revocation-epoch-chain.v1` | [Epoch-chain profile](revocation-epoch-chain-conformance-v1.md), [outbox](revocation-outbox-v1.md) | `ada_ledger.revocation_delivery` |
| Cascade semantics and the five-second freshness objective | — | [0.21 profile §5](protocol-profile-adae-021-v1.md#5-cascading-revocation) | `ada_ledger.postgres`, migrations |

### 3.3 Evidence

| Concern | Identifier | Specification | Reference code |
|---|---|---|---|
| Signed action receipt | `adae-action-receipt/1`, JWS `typ=adae-receipt+jws` | [0.21 profile §6.1](protocol-profile-adae-021-v1.md#61-action-receipt) | `ada_ledger.receipts` |
| Execution evidence bundle | `adae-execution-evidence/1` | [Execution enforcement](execution-enforcement-v1.md) | `ada_ledger.evidence` |
| Provenance evidence | `adae-provenance-evidence/1` | [0.21 profile §6.3](protocol-profile-adae-021-v1.md#63-evidence-bundle-verification) | `ada_ledger.provenance_verify` (`adae-verify`) |
| Merkle checkpoints | `adae-merkle-checkpoint/1`; C2SP tlog notes | [Merkle transparency](merkle-transparency-v1.md), [0.21 profile §6.2](protocol-profile-adae-021-v1.md#62-transparency-leaf-and-checkpoint) | `ada_ledger.transparency`, `ada_ledger.tlog`, `ada_ledger.witness` |
| Witnessed evidence package | `adae-witnessed-evidence/1` | [Witnessed evidence](witnessed-evidence-v1.md) | `ada_ledger.evidence` (`adae-verify-evidence`) |

### 3.4 Responsibility records

| Concern | Identifier | Specification | Schema | Reference code |
|---|---|---|---|---|
| Per-hop responsibility record and acceptance | `adae-responsibility-statement/1`, `adae-responsibility-acceptance/1` | [Responsibility binding](responsibility-binding-v1.md) | [`responsibility-binding-v1.schema.json`](../schemas/responsibility-binding-v1.schema.json) | `ada_ledger.responsibility` |
| Cross-organization responsibility statement (COSE_Sign, two organization signatures) | `adae-liability-statement/1` (**legacy identifier**, frozen) | [Cross-org responsibility design](design/06-cross-org-responsibility.md), [0.21 profile §7](protocol-profile-adae-021-v1.md#7-cross-organization-responsibility-binding) | — | `ada_ledger.cross_org_responsibility` (deprecated alias `ada_ledger.liability`) |

Responsibility records are evidence of which parties signed which terms. They do not by themselves establish legal liability ([threat model R6](threat-model.md#7-residual-risks)). The cross-organization profile keeps its original identifier because the identifier is inside the signed bytes of published conformance vectors and stored statements; the design note explains the choice.

## 4. Verification rules (summary)

These summaries point to the normative text; where they differ, the linked profile wins.

- **Chain verification:** verify every envelope signature, the parent digest link, the signer-to-delegatee key binding and monotonic attenuation of action, resource, audience, validity, hop, call and spend ceilings ([delegation profile §5–6](protocol-profile-adae-delegation-v1.md#5-attenuation-rules)). Signature validity alone is never permission to execute ([§7](protocol-profile-adae-delegation-v1.md#7-relying-party-obligations-beyond-chain-verification)).
- **Binding:** the mTLS peer SPIFFE ID, the JWT-SVID subject and the terminal delegation principal MUST agree under the host relay policy, and the terminal delegatee MUST prove possession of its key over the exact request ([cross-layer binding](cross-layer-binding-v1.md), [0.21 profile §2](protocol-profile-adae-021-v1.md#2-trust-and-identity-model)).
- **Acceptance:** nonce, call count, spend and the current revocation epoch are checked and committed in one tenant-serialized transaction; a rejection leaves all of them unchanged ([0.21 profile §4.2](protocol-profile-adae-021-v1.md#42-atomic-invariants), [ledger state machine](ledger-state-machine.md)).
- **Execution:** the executor claims an accepted, unused receipt once, rechecks revocation and binding, and only then dispatches ([execution enforcement](execution-enforcement-v1.md), [0.21 profile §4.3](protocol-profile-adae-021-v1.md#43-execution-time-recheck)).
- **Revocation:** stale, missing or inconsistent revocation state denies; acknowledgement establishes freshness and never restores revoked authority ([0.21 profile §5](protocol-profile-adae-021-v1.md#5-cascading-revocation)).
- **Evidence:** a bundle MUST be verifiable offline with trust keys loaded independently from the producer; checkpoints require a quorum of distinct witnesses ([0.21 profile §6.3](protocol-profile-adae-021-v1.md#63-evidence-bundle-verification), [witnessed evidence](witnessed-evidence-v1.md)).

## 5. Conformance

| Suite | Cases | Description |
|---|---|---|
| `adae.spiffe-jwt-svid.v1` | 22 | [Adversarial JWT-SVID suite](adversarial-conformance-v1.md) |
| `adae.delegation-chain.v1` | 29 | [Delegation chain](delegation-chain-conformance-v1.md) |
| `adae.cross-layer-binding.v1` | 17 | [Cross-layer binding](cross-layer-binding-conformance-v1.md) |
| `adae.revocation-freshness.v1` | 35 | [Revocation freshness](revocation-freshness-conformance-v1.md) |
| `adae.revocation-event.v1` | 33 | [Revocation event](revocation-event-conformance-v1.md) |
| `adae.revocation-request.v1` | 22 | [Revocation request](revocation-request-conformance-v1.md) |
| `adae.revocation-epoch-chain.v1` | 16 | [Epoch chain](revocation-epoch-chain-conformance-v1.md) |
| `adae-conformance-corpus/1` (0.21) | 58 | [Corpus profile](../conformance/PROFILE.md), [manifest](../conformance/manifest.json) |
| `adae-argument-constraints/1` (experimental) | 7 | [Offline vectors](../conformance/argument-constraints-v1/vectors.json) |

Run instructions are in [CONFORMANCE.md](../CONFORMANCE.md). A separately written Go verifier ([interop/go](../interop/go/README.md)) checks the published 0.21 delegation and attenuation vectors, cross-layer binding, and the four revocation suites; it was written by this project without calling the Python code, and it does not enforce ledger state, replay/budget, receipts, witness quorum or responsibility statements. Passing a suite means matching the published vectors. It is not certification.

## 6. Out of scope and not claimed

ADAE does not claim conformance with WIMSE, SCITT or AuthZEN, does not implement Biscuit, IETF RATS/EAT, DPoP (RFC 9449) or OAuth token exchange as a server (RFC 8693 actor context is read only), and does not claim FIPS validation, FedRAMP authorization or any NIST control implementation. See [standards alignment](standards-alignment.md) and the [compliance mapping](compliance-mapping.md).

## 7. Versioning

- This overview is versioned with the release line (`v0.21 draft`). It changes when a profile is added, versioned or retired.
- Profile identifiers are stable once published. A breaking change gets a new identifier (for example `/2`); the old identifier stays documented while vectors or stored data depend on it.
- Conformance corpora are fingerprinted (SHA-256 manifest). A corpus change requires a new manifest and release note.
