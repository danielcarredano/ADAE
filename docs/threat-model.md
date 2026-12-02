# ADAE Threat Model

| | |
|---|---|
| **Scope** | The ADAE library (`src/ada_ledger`), its PostgreSQL schema (`migrations/`, `database/baselines/`), its wire formats (`docs/`, `schemas/`), and this repository's build and release pipeline. |
| **Method** | STRIDE per trust boundary, followed by adversary-centred analysis and an explicit list of residual risks. |
| **Status** | Living document for an **alpha** project. It describes what the design intends, what `main` enforces today, and what is not yet enforced. "In progress" marks work under active development on the `hardening/v1-core` branch that has not merged. |
| **Last reviewed** | 2026-12-01 |

ADAE answers one question at the moment an AI agent tries to act: *is this specific request backed by unbroken, unrevoked, sufficiently narrow authority from a principal we trust, and can we prove that afterwards?* It is a policy decision and enforcement component, not an identity provider, a TLS stack, or a payment processor.

## 1. Design goals

The threat model is organised around five design goals. Section 8 records the honest status of each.

| # | Goal | Short name |
|---|---|---|
| G1 | Bind the authenticated **network** identity (mTLS peer / SPIFFE ID) and the **application** identity (delegated principal) of each request, so neither can be substituted. | Dual-layer binding |
| G2 | Let authority pass through several agents, with each hop able only to **narrow** scope, validity, depth and budgets. | Multi-hop attenuation |
| G3 | Check revocation **per request**, fail closed, including on long-lived keep-alive / streaming connections, so a revocation takes effect on the next request rather than the next connection. | Per-request fail-closed revocation |
| G4 | Produce provenance that a third party can verify **without trusting the operator** that produced it (not self-attested). | Independent provenance |
| G5 | Bind each delegation to signed statements of responsibility from both organisations, so accountability survives across organisational boundaries. | Cross-org liability binding |

## 2. Assets

| ID | Asset | Why it matters | Primary property |
|---|---|---|---|
| A1 | Root-authority private keys (tenant trust anchors) | Originate all delegated authority | Confidentiality, integrity |
| A2 | Delegatee signing keys (per hop) | Extend chains within delegated scope | Confidentiality |
| A3 | Revocation-authority keys and the revocation state (epochs, events, acknowledgements) | Withdraw authority | Integrity, availability, freshness |
| A4 | Delegation chains and their digests | Express who may do what | Integrity |
| A5 | Budget counters (`max_calls`, `max_spend_minor` usage) | Bound damage | Integrity, atomicity |
| A6 | Nonces / JTIs and execution-attempt keys | Prevent replay | Integrity, uniqueness |
| A7 | Action receipts, execution outcome events, evidence bundles | Prove what happened | Integrity, non-repudiation |
| A8 | Transparency log leaves and checkpoints; witness keys | Make history tamper-evident | Integrity, consistency |
| A9 | Responsibility statements and acceptances | Allocate accountability | Integrity, non-repudiation |
| A10 | Database credentials (`service_role`, RDS IAM tokens) and the database itself | Everything above is stored here | Confidentiality, integrity |
| A11 | OIDC / SPIFFE trust configuration (issuer, JWKS URL, trust bundles, algorithm allowlists) | Anchors caller authentication | Integrity |
| A12 | Source code, CI workflows, release artifacts | Supply chain | Integrity, provenance |
| A13 | Delegation and audit data about principals | Privacy of the organisations and people involved | Confidentiality |

## 3. System and trust boundaries

```
 Principal org (root)                      Relying org (service)
 ───────────────────                       ──────────────────────────────────────────────
 [Root key / KMS] ──signs──▶ chain ──┐
                                     │  TB1 network (mTLS, SPIFFE)
 [Agent A] ──sub-delegates──▶ [Agent B / gateway] ════════════▶ [ADAE verifier / MCP server]
                                     │  TB2 application (OAuth token, RFC 9421,      │
                                     │      delegation chain)                         │ TB3 DB
                                     │                                                ▼
                                     │                                  [PostgreSQL ledger: trust anchors,
                                     │                                   revocation epochs, budgets, nonces,
                                     │                                   receipts, Merkle leaves]
                                     │                                                │ TB4 tool boundary
                                     │                                                ▼
                                     │                                  [Execution gateway] ──▶ [Downstream API]
                                     │                                                │ TB5 evidence export
                                     ▼                                                ▼
                         [Revocation authority] ──TB6 revocation fan-out──▶ [Consumers / workers]
                                                   [Witnesses]  ◀──TB7 checkpoints── [Transparency log]
 Build: [Maintainer] ──TB8──▶ [GitHub repo + Actions] ──▶ [PyPI / GitHub Releases] ──▶ [Deployer]
```

| ID | Boundary | Crossing | Assumed protections |
|---|---|---|---|
| TB1 | Network | Caller workload → ADAE host | TLS 1.3 with mTLS; peer SPIFFE ID from the authenticated certificate |
| TB2 | Application | Request content → verifier | OAuth access token (fixed issuer, pinned JWKS), JWT-SVID, RFC 9421 signature, delegation chain |
| TB3 | Database | ADAE process → PostgreSQL | `sslmode=verify-full`; `service_role` only; `SECURITY DEFINER` RPCs with pinned `search_path` |
| TB4 | Tool / side effect | Execution gateway → downstream adapter | One-time claim committed before the call; receipt rechecked |
| TB5 | Evidence | Operator → third-party auditor | Offline verification (`adae-verify-evidence`) |
| TB6 | Revocation | Revocation authority → every consumer | Signed revocation JWS, exact-epoch signed acknowledgements, durable outbox |
| TB7 | Transparency | Log operator → witnesses / auditors | Merkle inclusion/consistency proofs, witness-signed checkpoints |
| TB8 | Supply chain | Contributor → repository → release | Pull requests, CI, pinned actions, signed provenance (Section 6) |
| TB9 | Tenant | Tenant A ↔ tenant B in one deployment | Tenant-scoped rows, RLS, per-tenant advisory locks |

**Trusted** (outside the threat model unless stated): the PostgreSQL server and its superuser; the host OS and Python runtime; the cryptographic primitives (Ed25519, SHA-256) and the `cryptography` library; the OIDC IdP and SPIRE server as configured; the relying party's clock to within a small skew.

## 4. Adversaries

| ID | Adversary | Capabilities | Goals |
|---|---|---|---|
| ADV1 | **Malicious agent** (a legitimate delegatee acting badly) | Holds its own delegatee key and a valid chain; can craft any request, chain or sub-delegation; can run many requests concurrently | Exceed its scope or budget; act after revocation; delegate more than it holds; impersonate another principal |
| ADV2 | **Compromised executor / workload** | Holds a valid SVID and executor signing key in one tenant; can call ADAE RPCs | Record actions against delegations it does not hold; replay receipts; poison budgets; claim side effects that did not happen |
| ADV3 | **Malicious log operator** (including the ADAE operator's DBA) | Controls the database and transparency log storage; can rewrite rows and serve chosen views | Fork or rewrite history; hide an action or a revocation; fabricate evidence |
| ADV4 | **Colluding witnesses** | Control some witness keys | Cosign inconsistent checkpoints (split view) |
| ADV5 | **Rogue tenant administrator** | Admin in one tenant; may control the IdP claims of its users | Escalate within the tenant; reach another tenant's data; approve its own trust anchors; revoke others' authority |
| ADV6 | **Network attacker** | On-path between components; can observe, replay, delay and drop; cannot break TLS | Replay requests; strip or delay revocations; substitute tokens or chains |
| ADV7 | Supply-chain attacker | Compromises a dependency, a GitHub Action, a maintainer account or the release path | Ship a backdoored release |

## 5. STRIDE analysis

Each threat lists the mitigation in the design and its status on `main`. **Enforced** means implemented and tested on `main`. **Library** means implemented as a library function but not on the default request path. **Gap** means not yet implemented. Residual risks are collected in Section 7.

### 5.1 Spoofing

| ID | Threat | Adversary | Mitigation | Status |
|---|---|---|---|---|
| S1 | Present a chain rooted in an untrusted key | ADV1 | Root keys and root principal supplied out of band, per tenant and issuer, from the trust-anchor registry; JWK thumbprint check | Enforced (enterprise path) |
| S2 | Extend a chain without the parent-delegated key | ADV1 | Child must be signed by the exact `delegatee_signing_key` of its parent (whole JWK, not a `kid` lookup) | Enforced |
| S3 | Steal a bearer access token and replay it with a (non-secret) chain | ADV6, ADV1 | Holder binding: DPoP (RFC 9449), mTLS-bound token (RFC 8705), or RFC 9421 signature by the final delegatee key | **Gap** (M2). Terminal delegatee bound to OAuth `sub` by string equality only |
| S4 | A gateway relays an application principal it is not allowed to carry | ADV2 | `verify_cross_layer_binding`: TLS peer = SVID subject; server-side relay policy | **Library**; not wired into the MCP path. In progress |
| S5 | Substitute an ID token or another audience's token | ADV6 | Fixed issuer, pinned JWKS, asymmetric allowlist, exact `aud`/`resource`; `jku`/`x5u`/`crit` rejected | Enforced; `typ` also accepts `JWT` (L3) |
| S6 | Inject a JWKS or bundle URL through token headers | ADV6 | No header-driven key discovery anywhere | Enforced |
| S7 | Forge tenant membership through an IdP claim | ADV5 | Map `(iss, sub)` → tenant through the database, or require an admin-only claim namespace | **Gap** (M3): tenant taken from a token claim |
| S8 | Approve one's own trust anchor | ADV5 | Two-person rule (proposer cannot approve/activate); proof-of-possession challenge | Enforced |

### 5.2 Tampering

| ID | Threat | Adversary | Mitigation | Status |
|---|---|---|---|---|
| T1 | Modify a payload after signing | ADV1, ADV6 | Ed25519 over JCS; strict parsing (duplicate members rejected, exact field sets, canonical base64url) | Enforced |
| T2 | Splice envelopes between chains, or truncate | ADV1 | `parent_digest` covers the complete signed parent; contiguous `hop`; shared `root_id`; request checked at every hop | Enforced. A prefix is a valid chain for its own final delegatee, by design |
| T3 | Escalate scope at a child hop | ADV1 | Attenuation rules A1–A8 (protocol profile §5) | Enforced |
| T4 | Exploit JSON/JCS ambiguity (number forms, big integers, Unicode) | ADV1 | JCS with IEEE-754 exactness; no bool-as-int; integers ≤ 2^53; no Unicode normalisation | Enforced; cross-implementation vectors not yet published |
| T5 | Record actions against arbitrary delegation digests, or pre-register a victim digest with wrong ceilings (budget poisoning) | ADV2 | Recompute digests and ceilings server-side from verified envelopes; one blessed acceptance API | **Gap on `verify_and_consume_http_bundle` / `consume_bundle`** (H2). Enforced on the MCP enterprise path. In progress |
| T6 | Rewrite ledger rows | ADV3 | Append-only triggers; hash-linked audit and outcome events; Merkle log | Partial: triggers stop the application role, not a DBA. See R3 |
| T7 | Shadow a function through `search_path` in a `SECURITY DEFINER` RPC | ADV2, ADV5 | Pin `search_path = pg_catalog, pg_temp`; schema-qualify every call | **Gap in migration 006** (H1, unqualified `digest()`). In progress |
| T8 | Tamper with a release | ADV7 | SHA-pinned actions, least-privilege workflow tokens, SLSA provenance, Sigstore signatures, PyPI Trusted Publishing | Added by repository hardening (Section 6) |

### 5.3 Repudiation

| ID | Threat | Adversary | Mitigation | Status |
|---|---|---|---|---|
| R-1 | Delegator denies having delegated | ADV1 / org | Ed25519 signature by the delegator's key; responsibility statement (G5) | Enforced for signatures; responsibility records are **Library** |
| R-2 | Delegatee denies having accepted terms | Org | Separate delegatee acceptance signature over the exact statement digest | **Library**; not required at acceptance |
| R-3 | Operator denies, or invents, an action | ADV3 | Signed receipts; every receipt in a witnessed transparency log; verifier requires inclusion proof | **Gap** (H5): evidence bundles are unsigned hash chains; log not wired into acceptance |
| R-4 | Executor claims a side effect did or did not happen | ADV2 | One-time claim before invocation; `claimed → succeeded / failed / indeterminate`; stable idempotency key | Enforced for ADAE's own record; exactly-once against remote APIs is explicitly not claimed |

### 5.4 Information disclosure

| ID | Threat | Adversary | Mitigation | Status |
|---|---|---|---|---|
| I1 | Read another tenant's rows | ADV5 | RLS by tenant membership; `service_role`-only RPCs; tenant-scoped keys | Enforced in SQL; depends on S7 |
| I2 | Leak database credentials to clients | ADV6 | Credentials backend-only; RDS IAM tokens per connection; `verify-full` TLS | Enforced in host runtime; library users can still pick weaker `sslmode` (L11) |
| I3 | Chains reveal the delegation graph and limits | ADV6 | TLS; pseudonymous principals recommended | Deployment responsibility |
| I4 | Key IDs leak account identifiers | ADV6 | Opaque `kid`; KMS ARN not used as `kid` | **Gap** (L10) |
| I5 | Verbose rejection reasons help an attacker | ADV1 | Generic external errors; detailed internal codes (protocol profile §8) | Partially; messages are descriptive today |

### 5.5 Denial of service

| ID | Threat | Adversary | Mitigation | Status |
|---|---|---|---|---|
| D1 | Huge chains or arrays exhaust CPU | ADV1 | Chain length bound (16, max 64); array bounds recommended | Chain bound enforced; array and responsibility-record bounds are a **Gap** (L6) |
| D2 | Tenant-wide lock contention, O(revocations) per action | ADV1, ADV2 | Per-consumer watermark row; rate limits | **Gap** (M5) |
| D3 | One dead-lettered revocation delivery blocks all actions in a tenant | ADV6 | Fail-closed by design; alerting and operator requeue | Enforced (availability trade-off accepted) |
| D4 | A future-effective revocation stalls cascade evaluation | ADV5 | Ignore not-yet-effective revocations | **Gap** (L8) |
| D5 | Unknown-`kid` JWKS refetch storm | ADV6 | PyJWT refetch cooldown; floor dependency version | Partial (L4) |

### 5.6 Elevation of privilege

| ID | Threat | Adversary | Mitigation | Status |
|---|---|---|---|---|
| E1 | Exceed budgets through concurrent siblings | ADV1 | Every action counted against every ancestor under a tenant advisory lock; PostgreSQL race tests | Enforced |
| E2 | Act after revocation on a keep-alive / streaming connection | ADV1, ADV6 | Revocation checked per request inside the accepting transaction; exact-epoch acknowledgements; fail closed when stale (G3) | Enforced for **delegation** revocation |
| E3 | Act with a revoked agent, issuer, executor or workload key | ADV1, ADV2 | Check every key and principal the chain depends on in the same locked transaction | **Gap** (H3): only delegation digests are checked at runtime. In progress |
| E4 | Execute a receipt long after its delegation expired | ADV2 | Store chain `min(expires_at)` and `execute_before` in the receipt; enforce in the claim RPC | **Gap** (M4). In progress |
| E5 | Revoke authority one has no right to revoke | ADV5 | Scoped revocation authority (issuer of the hop or an ancestor, or tenant revocation authority) | **Gap** (M6) |
| E6 | SQL amount parsing accepts `0.4` / `1e3` | ADV2 | Strict integer regex in SQL | **Gap** (M7). In progress |
| E7 | Expose the demo's unauthenticated `/api/reset` | Anyone | Demo binds to `127.0.0.1` by default; documented as simulation only | Deployment responsibility (L12) |

## 6. Repository and supply-chain controls

| Control | Where |
|---|---|
| Apache-2.0 license, NOTICE | `LICENSE`, `NOTICE` |
| Private vulnerability reporting, 90-day disclosure | `SECURITY.md` |
| All GitHub Actions pinned to full commit SHAs; `permissions: read-all` at the top level, write scopes per job only | `.github/workflows/*.yml` |
| Dependency vulnerability audit on every CI run | `pip-audit` step in `ci.yml` |
| Dependency review on pull requests | `ci.yml` (`dependency-review` job) |
| Static analysis | `codeql.yml` (Python, `security-extended`) |
| Supply-chain posture score | `scorecard.yml` (OpenSSF Scorecard) |
| Automated dependency updates | `.github/dependabot.yml` (pip and GitHub Actions, weekly) |
| Signed, attested releases | `release.yml`: sdist + wheel, CycloneDX SBOM, SLSA build provenance, Sigstore signatures, PyPI Trusted Publishing gated on the `pypi` environment (see `RELEASING.md`) |
| Review gate | `CODEOWNERS`; branch ruleset on `main` (pull request required, `test` check required, no force-push or deletion) |
| Contribution provenance | DCO sign-off (`CONTRIBUTING.md`) |

## 7. Residual risks

These are known, accepted-for-now or not-yet-fixed risks. They are listed so that reviewers do not have to find them.

| ID | Risk | Affects | Severity (current) | Plan |
|---|---|---|---|---|
| R1 | Bearer tokens are not sender-constrained; a stolen token plus a chain is sufficient on the MCP path (S3) | G1 | High | DPoP / mTLS-bound tokens or RFC 9421 by the terminal delegatee key |
| R2 | Cross-layer binding is a library function, not enforced on the default path (S4) | G1 | High | Wire into a gateway profile with tests. In progress |
| R3 | Provenance is operator-attested: evidence is unsigned, the log is not written on acceptance, and witnesses are in-process. A malicious operator (ADV3) can fabricate a self-consistent history | G4 | High | Signed receipts; append every receipt in the acceptance transaction; C2SP checkpoints cosigned by ≥ 2 externally operated witnesses; verifier requires inclusion proofs |
| R4 | Colluding witnesses (ADV4) can cosign a split view if they reach quorum | G4 | Medium (once R3 is fixed) | Witnesses run by independent organisations; gossip of checkpoints; monitors |
| R5 | Key and identity revocation is not enforced at acceptance or execution (E3) | G3 | High | In progress |
| R6 | The low-level HTTP-bundle acceptance path trusts caller-supplied digests and ceilings (T5) | G2, G3 | High | In progress (single verified acceptance API) |
| R7 | Migration 006 breaks, and is a shadowing risk, when pgcrypto lives in the `extensions` schema (T7) | Integrity | High | In progress |
| R8 | Tenant derived from an IdP claim (S7) | Tenant isolation | Medium | Database-backed membership mapping |
| R9 | Execution freshness unbounded (E4); revocation authority unscoped (E5); SQL amount parsing (E6) | G2, G3 | Medium | In progress / planned |
| R10 | Per-tenant serialisation and O(revocations) checks (D2) | Availability | Medium | Watermark rows; rate limiting |
| R11 | Responsibility records are cryptographic acknowledgements, not legal instruments, and are not required at acceptance | G5 | Medium | Require at acceptance where configured; legal review of terms registry |
| R12 | Malicious database superuser or host compromise | All | Out of scope | Independent provenance (R3) limits undetected tampering; it does not prevent it |
| R13 | No independent security audit; single maintainer | All | — | External audit after the in-progress fixes land |

## 8. Status of the design goals

| Goal | Status on `main` | Notes |
|---|---|---|
| G1 Dual-layer binding | **Partial** | `binding.py` implements and tests it; not enforced on the MCP path; tokens are bearer (R1, R2). In progress |
| G2 Multi-hop attenuation | **Implemented** | `delegation.py`; enforced on the enterprise path; budgets enforced atomically across ancestors. The HTTP-bundle path gap (R6) is in progress |
| G3 Per-request fail-closed revocation | **Partial** | Per-request, fail-closed for delegation digests, under the same lock as acceptance, independent of connection lifetime. Key/identity revocation not enforced (R5). In progress |
| G4 Independent provenance | **Not yet** | Correct Merkle/RFC 9162 library and checkpoint format exist; no external witnesses, unsigned evidence (R3) |
| G5 Cross-org liability binding | **Partial** | Dual-signature responsibility records implemented and tested as a library; not required at acceptance; no legal review (R11) |

## 9. Review triggers

Revisit this document when any of the following changes: a wire format or version identifier; the acceptance or execution SQL; the trust-anchor or revocation lifecycle; the set of supported identity mechanisms; the release pipeline; or when a security advisory is published.
