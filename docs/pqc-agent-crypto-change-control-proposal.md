# ADAE post-quantum agent cryptography change control — proposal

**Status:** draft design proposal with an isolated Phase 1 policy-verifier prototype. This is not a production enforcement feature. The prototype does not gate ADAE's execution gateway, configure TLS, authenticate runtime measurements, or migrate existing ADAE delegation/revocation/evidence signatures. No production PQC enforcement is enabled by this proposal.

**Target:** an additive, versioned ADAE profile for cryptographic policy, change authorization, runtime assurance and conformance.

## 1. Executive objective

ADAE should prevent an AI agent or delegated workload from silently weakening, replacing, bypassing, or deploying cryptographic controls that a system owner has approved. It should make such changes attributable, policy-checked, observable and blockable at an enforcement boundary.

The product objective is **cryptographic change control and attestation for AI-agent workloads**, not a claim that ADAE can prove an algorithm unbreakable or protect actions that never pass through an ADAE-controlled enforcement point.

The protected outcome is:

> A workload may propose a cryptographic change, but it cannot approve its own policy, silently downgrade an approved configuration, suppress the evidence of a downgrade, or invoke a protected deployment action when the observed runtime state violates the independently authorized cryptographic policy.

ADAE must fail closed for protected actions when the governing policy is missing, stale, rolled back, unverifiable, ambiguous, or impossible to measure.

## 2. Why this matters now

The standards landscape now provides concrete migration targets:

- NIST FIPS 203 defines ML-KEM for post-quantum key establishment.
- NIST FIPS 204 defines ML-DSA and FIPS 205 defines SLH-DSA for post-quantum signatures.
- IETF RFC 10024 (August 2026) specifies TLS 1.3 PQ/T hybrid key-agreement groups: `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
- IETF RFC 9964 (May 2026) specifies ML-DSA serialization for JOSE and COSE.
- NIST IR 8547 (final, October 2026) describes the transition from quantum-vulnerable public-key algorithms and highlights earlier timelines for high-value federal systems.

References:
- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547 — Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [IETF RFC 10024 — PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [IETF RFC 9964 — ML-DSA for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9964.html)
- [SPIFFE specification PR #419](https://github.com/spiffe/spiffe/pull/419), merged 17 November 2026, admits ML-DSA algorithms for JWT-SVID and WIT-SVID specifications. [SPIFFE issue #427](https://github.com/spiffe/spiffe/issues/427) remains an open discussion about audience-specific signing-algorithm requirements/preferences in Workload API requests (checked 8 December 2026). Specification support, SPIRE implementation support, release availability and peer interoperability are separate gates; verify each exact version.

NIST's 2026 transition plan distinguishes key establishment from digital signatures. The federal transition schedule is risk-based; high-value/high-impact systems have earlier milestones than the general 2035 transition horizon. ADAE must model those as separate cryptographic purposes and migration states rather than one generic `quantum_safe=true` switch.

## 3. Baseline audit of the current ADAE tree

The current `main` branch was inspected before this proposal was written.

| Area | Observed baseline | Gap for this proposal |
|---|---|---|
| Delegation and trust-anchor proof | Current trust path includes Ed25519 signatures and JWS verification | No ML-DSA or SLH-DSA signature profile found |
| Revocation statements | Existing signed revocation JWS uses the current classical trust model | No PQ signature verification or versioned PQ revocation profile found |
| JWT/OIDC trust | Supabase access-token verifier permits explicitly configured ES256/RS256 | External issuer signature capabilities are not PQ-attested by ADAE |
| Workload transport | SPIFFE/SPIRE SVIDs, mTLS and TLS context rotation are implemented | No verified record of the actual negotiated hybrid KEM group was found in the inspected TLS rotation path |
| Dependency/runtime integrity | Dependency audit, CI, SBOM and release provenance controls exist | No cryptographic-provider allowlist or runtime crypto configuration attestation was found |
| Conformance corpus | Delegation, attenuation, binding, revocation, receipt, checkpoint and liability suites exist | No dedicated crypto policy, PQ downgrade or cryptographic-change adversarial suite found |

This is a source-tree review, not a full cryptographic audit. It establishes a design gap, not proof that every deployment lacks independent PQ controls. Existing classical signatures remain necessary for compatibility until an explicit, versioned migration profile is implemented and deployed.

### 3.1 Phase 1 prototype status (draft branch; not a release)

An isolated version-1 policy verifier prototype has since been added on this draft branch:

- `src/ada_ledger/crypto_policy.py` verifies compact RFC 9964 ML-DSA JWS policies against an independently provisioned public-key map. It checks strict protected headers, canonical JCS payloads, duplicate JSON properties, issuer/key binding, tenant and exact SPIFFE workload scope, validity and expiry, policy epoch and parent digest, required purposes, hybrid TLS groups and signature-algorithm requirements.
- `interop/go/crypto_policy.go` independently implements the same verification rules using `filippo.io/mldsa` v1.0.0. The repository's current Go CI toolchain is 1.26.11; this bridge provides the ML-DSA API on pre-1.27 Go and wraps the standard library implementation on Go 1.27 and later. [Package documentation](https://pkg.go.dev/filippo.io/mldsa). The returned Go verified-policy type keeps its enforcement state private and only exposes deep-copy snapshots.
- `schemas/crypto-policy-v1.schema.json` publishes the strict policy shape. `interop/go/testdata/crypto_policy_v1.json` is an ML-DSA-65 JWS vector generated by Python and verified by both languages. `interop/go/testdata/crypto_policy_v1_go.json` is independently generated by Go and verified by Python. These establish bidirectional cross-language signature/canonicalization interoperability for this profile and test vector.
- The Go prototype also has `ObserveCryptoPolicyTLSConnection`, which obtains the actual negotiated group from a completed Go `crypto/tls` connection, requires normal peer-chain validation and the expected SPIFFE URI SAN, binds the observation to the verified policy digest and peer-certificate digest, and rejects expired policies or non-allowlisted groups. A live handshake test negotiates `X25519MLKEM768` successfully and forces classical-only `X25519` to prove the downgrade is denied.
- Python tests exercise invalid signatures, malformed/non-canonical JWS and JSON, scope mismatch, rollback, expiry, unknown/legacy algorithms, and non-hybrid TLS observations. Go tests include both verification vectors, tampering/scope/rollback/invalid-key tests, immutable snapshots, an actual hybrid TLS handshake, classical downgrade rejection, race detection, `go vet`, and a bounded fuzz target.

**Critical limits of this prototype:** the trusted public-key map and minimum epoch/parent digest are supplied by the caller; this code does not yet persist or atomically advance that anti-rollback state. The Go TLS observer reads a real local `crypto/tls` connection and verifies the peer's certificate chain and SPIFFE URI, but it does not attest the local workload identity, sign/export remote-verifiable evidence, or integrate with a service-mesh/proxy deployment. The signature helper checks an algorithm set; it does not itself verify each delegation/revocation/evidence signature. No ADAE host/execution/deployment adapter calls these checks yet, so this prototype alone cannot block an agent action. The handshake test exercises Go's TLS stack, not a live SPIRE deployment or a production customer topology. Those are explicit follow-on gates, not implied capabilities.

SPIRE's open [issue #7205](https://github.com/spiffe/spire/issues/7205) tracks ML-DSA support for X.509 and JWT SVID issuance and is marked backlog; specification support in SPIFFE and implementation support in SPIRE must not be conflated. At this audit point, the ADAE prototype is not a SPIRE ML-DSA SVID adapter.

### 3.2 Durable PostgreSQL policy trust and history (draft branch)

A new migration, `20261210055000_adae_crypto_policy_state_v1.sql`, adds:

- Tenant-scoped, public-only ML-DSA trust keys. Public key bytes and issuer/algorithm/key ID are immutable; revocation is terminal, cannot be future-dated, and does not delete history. Private signing keys are not stored in ADAE's database.
- Append-only, per-workload signed policy history with the complete compact JWS, policy digest, policy epoch and parent digest.
- A tenant-scoped PostgreSQL advisory transaction lock shared by policy-key registration, key revocation and policy publication. The database trigger independently requires genesis epoch 1, then exactly contiguous epochs and exact parent-digest continuity, and checks that the signing key is registered, not revoked and within its validity period.
- `PostgresLedger` methods to register/revoke public keys, verify and publish the exact next policy epoch, and load/re-verify the latest policy before execution. Loading uses a fresh READ COMMITTED snapshot after the advisory lock so a reader that waited for a concurrent publisher sees the committed policy head.
- A matching Supabase CLI migration mirror. RLS is enabled and forced; anon/authenticated receive no table access, while the backend service role receives only the operations required by the ledger methods. The version table is append-only at the trigger and grant layers.

The new `tests/test_crypto_policy_postgres.py` exercises key registration/rotation/revocation, exact epoch/parent continuity, stale-policy replay rejection, concurrent epoch publishers, append-only history and table ACLs. The CI workflow runs it against the fresh 0.21 PostgreSQL integration layout, after the migration mirror has been applied.

**Trust-bootstrap limit:** registering the first public key is a privileged control-plane operation. This database layer does not itself decide who may bootstrap a tenant's first key; that authority must be restricted to an independently authenticated administrator/provisioning workflow. A compromised service-role credential remains a high-impact trust-boundary compromise. The DB trigger enforces sequence integrity and active-key checks; the Python verifier checks the ML-DSA signature and policy contents on publication and every load. The DB trigger does not implement ML-DSA verification inside PostgreSQL.

### 3.3 ExecutionGateway pre-dispatch integration hook (draft branch)

A separate gateway integration slice is now implemented in `src/ada_ledger/execution.py`:

- `ExecutionGateway` accepts a trusted in-process `CryptoPolicyExecutionGate`. The gateway calls it after receipt validation, the durable execution claim, distributed replay authorization (when configured), and final executor-identity/expiry revalidation, immediately before the downstream adapter call.
- `require_crypto_policy=True` makes gateway construction fail when no gate is supplied, and the execution path also fails before claiming a receipt if a required gate is later missing. A supplied gate is always enforced even when the compatibility flag is false.
- The returned authorization record must use the versioned `adae-crypto-execution-authorization/1` shape and bind the exact tenant, principal, OAuth client, action JTI/digest, executor SPIFFE ID, action name/audience, resource digest and parameter digest. It must include a policy ID/epoch/digest, runtime evidence digest, freshness timestamp, short expiry and self-digest. The default runtime-evidence age/authorization window is at most 30 seconds.
- Invalid, stale, denied or unavailable gate results complete the claimed attempt as failed with stable reason codes and return without invoking the downstream adapter. Successful gate evidence is included in the execution result so the normal receipt/event result digest covers it.
- Unit tests cover allowed dispatch, explicit denial, provider unavailability, wrong action/executor binding, stale/expired evidence, excessive authorization lifetime, required-gate omission/removal, and independent evidence-bundle validation.

**This is an enforcement hook, not yet a production PQC gate implementation.** The repository does not yet ship a durable PostgreSQL policy/key/epoch provider, an atomic anti-rollback update path, a signed runtime-measurement adapter for the Python gateway, or a remote-verifiable ML-DSA authorization-grant signature. The in-process gate implementation is therefore a trusted component that must be supplied by a deployment; the gateway does not pretend that the grant's self-digest is a cryptographic signature. `require_crypto_policy` defaults to `false` for existing integrations, so a deployment is not protected until it explicitly sets the flag and supplies a verified gate. These pieces are separate release gates before this can be marketed as active production enforcement.

## 4. Security objectives and threat model

### 4.1 Assets to protect

1. Approved cryptographic policy and its authority chain.
2. TLS protocol version, negotiated key exchange group and peer authentication behavior.
3. Signature and key-establishment algorithm selections for delegation, revocation, receipts, checkpoints and responsibility records.
4. Cryptographic provider binaries, libraries, configuration, dependencies and runtime flags.
5. Deployment actions, configuration changes, trust-store updates and exceptions.
6. Evidence showing which policy and runtime state governed a protected action.

### 4.2 Adversarial behaviors to detect and block

- Downgrade a required TLS 1.3 hybrid group to classical ECDHE, or silently remove ML-KEM from supported groups.
- Add a fallback path that is triggered when the PQ handshake fails.
- Change TLS minimum version, group preference, certificate validation, trust roots or client-authentication requirements.
- Replace or shadow an approved crypto library/provider, pin an unsafe version, or alter a lockfile, build image or runtime module.
- Change environment variables or provider configuration (including OpenSSL configuration) so effective runtime behavior differs from reviewed source configuration.
- Modify the verifier, test suite, policy manifest or reporting path to make a failed crypto check appear successful.
- Replay an older policy, roll back a policy epoch, reuse an expired exception or forge an agent-generated claim that PQ negotiation occurred.
- Replace a PQ signature with a classical signature in an object whose policy requires PQ verification.
- Exploit an interoperability gap by making a relying party accept a weaker algorithm than the issuer's or tenant's approved policy.

### 4.3 Explicit limits

ADAE cannot guarantee that any cryptographic algorithm will never be broken. It cannot stop a malicious agent from changing a host, cloud account, network route, or service that is outside the ADAE-controlled enforcement path. It cannot infer negotiated cryptographic state from a configuration file alone, and it cannot establish FIPS 140-3 validation merely because an implementation uses a NIST-standardized algorithm. Those require independently operated enforcement, trustworthy measurements, validated modules and deployment-level assurance.

## 5. Core architecture

### 5.1 Independently authorized cryptographic policy

Define a versioned `CryptoPolicyBundle` with, at minimum:

- stable policy identifier, monotonically increasing epoch, issuer and tenant/environment scope;
- validity window, expiry, revocation handle and parent-policy digest;
- separate purposes: TLS key establishment, certificate/key authentication, application signatures, revocation signatures, evidence/checkpoint signatures, symmetric encryption, hashes and KDFs;
- permitted protocol versions, groups, algorithms, parameter sets, providers, module versions and artifact digests for each purpose;
- explicit transition state for each purpose: `required`, `hybrid-required`, `allowed-with-expiring-exception`, or `prohibited`;
- evidence requirements and named adapters that are allowed to measure each runtime claim;
- change permissions and approval thresholds.

The policy must be signed by a trust authority outside the agent being governed. Policy updates must be monotonic and protected against replay/rollback. An agent can submit a proposal but must not hold the authority that approves its own proposed policy or exception.

High-risk downgrade exceptions require independent, separately authenticated approval, a reason, narrowly scoped targets, a short expiry, and a policy epoch increment. There is no silent or automatic fallback.

### 5.2 Bind crypto changes to delegation authority

Treat sensitive crypto changes as explicit ADAE actions, for example:

- `crypto.policy.propose`
- `crypto.config.stage`
- `crypto.provider.update`
- `crypto.config.deploy`
- `crypto.exception.request`

Delegation attenuation must bind tenant, workload identity, target service, repository/artifact, crypto purpose, environment, permitted operations, time window and approval requirement. Possessing a general code-edit or deployment permission must not imply permission to change cryptographic policy.

The final protected deployment gateway rechecks the accepted receipt, current policy epoch, revocation state, approvals and runtime evidence immediately before dispatch. If the check fails, the downstream adapter must not be invoked.

### 5.3 Measure effective runtime state

ADAE must distinguish declared configuration from the effective state observed at runtime. The assurance adapter should collect authenticated measurements of:

- negotiated TLS version and actual key-exchange group for each protected connection or a correctly scoped, freshness-bounded connection cohort;
- certificate/signature algorithms and peer identity evidence where available;
- crypto provider name, version, module/build digest and relevant configuration digest;
- workload image/binary digest, dependency-lock digest and deployment revision;
- policy identifier/epoch/digest, observation time, connection generation and evidence freshness;
- result of a signed, reproducible conformance probe.

The measurement must come from a trusted host, proxy, service mesh, runtime API or independent verifier—not an agent-supplied JSON field. Bind the evidence to the authenticated workload identity, connection/session, target and protected action. If the adapter cannot report the actual negotiated group, it must report `unknown`; a policy requiring PQ must deny on `unknown`.

### 5.4 Enforce, record and revoke

At policy decision and execution boundaries:

1. Verify workload identity and the full delegated authority chain.
2. Load the current independently signed crypto policy; reject stale or rolled-back epochs.
3. Verify approval evidence for the exact artifact and configuration digest.
4. Obtain fresh authenticated runtime measurements.
5. Compare measured state against the purpose-specific policy.
6. Deny before downstream invocation when any required fact is absent, invalid or disallowed.
7. Append a signed, hash-linked evidence event containing the policy digest, identity, action, artifact/configuration digests, observed crypto state and stable reason code.
8. Allow cascading revocation of the affected policy, provider, artifact, workload identity or exception without silently rewriting history.

Crypto-policy compromise must be treated as a trust-anchor event, not merely a configuration update.

## 6. Initial algorithm and protocol policy

This section identifies standards to evaluate; it is not a claim that current ADAE supports them.

### 6.1 TLS key establishment

- Use TLS 1.3 for the PQ/T hybrid profile.
- Evaluate RFC 10024 groups; select the allowed group set according to the customer’s interoperability and compliance requirements.
- Treat the actual negotiated group as the decisive runtime fact. A client offer or server configuration is not proof of a successful PQ-capable handshake.
- A deployment configured with a mandatory PQ/T profile must not transparently retry using classical-only key agreement.
- Preserve an explicit, expiring exception mechanism for peers that cannot yet interoperate; log and scope it to the exact endpoint and identity.
- Evaluate SPIRE's version-specific `experimental.require_pq_kem` and `curve_preferences` controls only after confirming the deployed release's behavior and measuring real handshakes on both outbound gRPC and terminating listeners. An experimental flag is not a substitute for runtime conformance evidence.

### 6.2 Signatures and long-lived evidence

Key establishment does not protect signatures. ADAE's signed delegation, revocation, receipt, checkpoint and responsibility records need a separate PQ migration plan.

- Evaluate ML-DSA using FIPS 204 and its JOSE/COSE serialization in RFC 9964.
- Evaluate SLH-DSA using FIPS 205 for profiles where a hash-based signature family is useful and its serialization/interoperability requirements are met.
- Do not invent proprietary algorithm identifiers or claim interoperability without matching a published profile.
- Keep legacy Ed25519/ES256/RS256 use explicit, purpose-specific and time-bounded during transition; never let a verifier accept “any valid signature” when local policy requires a PQ signature.
- Define a new versioned ADAE signature profile and test key rotation, cross-version verification, archive validation, revocation, replay and rollback before changing existing wire formats.
- For hybrid signatures, follow a published, finalized standard profile with explicit verifier requirements. Do not build a bespoke “classical OR PQ” acceptance rule: that can silently nullify the PQ requirement.

SPIFFE's specification support for ML-DSA in JWT-SVID and WIT-SVID was merged in PR #419 on 17 November 2026. That does not, by itself, prove that a particular SPIRE release, language SDK, identity provider or relying party implements it. SPIFFE issue #427 (open as of 8 December 2026) discusses audience-specific algorithm selection, which matters when a workload talks to PQ-capable internal peers and classical-only external identity providers. ADAE must test the exact SPIRE/SDK/peer versions and must not infer support from the specification change alone. Do not assume that PQ TLS automatically makes JWT-SVID, X.509-SVID, WIT-SVID or ADAE application signatures PQ-secure.

### 6.3 Symmetric cryptography and hashes

Do not treat every primitive as equally quantum-vulnerable. Maintain separate purpose-specific strength and migration policy for symmetric encryption, MACs, hashes and KDFs. Changes should follow applicable NIST guidance and application threat models, not an indiscriminate replacement of SHA-256 or all existing symmetric primitives.

## 7. Adversarial conformance requirements

Create a separate, independently consumable corpus with deterministic vectors, stable reason codes and a manifest of SHA-256 fingerprints. Every negative test must assert that no protected downstream adapter was invoked.

Minimum scenarios:

| Scenario | Required result |
|---|---|
| Agent removes ML-KEM hybrid group from a protected TLS configuration | Deny; record policy violation |
| Negotiation actually completes using classical-only key exchange under a PQ-required policy | Deny protected operation; record observed group |
| PQ group is offered but runtime measurement is missing or untrusted | Deny; never infer success from the offer |
| TLS handshake failure triggers an unapproved classical fallback | Deny and emit downgrade evidence |
| Agent swaps an approved crypto provider/library for an unapproved build | Deny deployment |
| Provider version, binary digest or runtime configuration differs from the approved manifest | Deny or require a separately authorized evaluation state |
| Agent edits policy, verifier, tests or evidence output without the policy authority's signature | Reject change and preserve the failed evidence |
| An older signed policy epoch is replayed | Reject rollback |
| An exception is expired, broadened, replayed or approved by the requesting agent | Reject exception |
| A receipt/revocation/checkpoint requires ML-DSA but only a classical signature is supplied | Reject verification |
| A signature object has duplicate, ambiguous or unprotected algorithm identifiers | Reject before trust decision |
| A verifier accepts a legacy signature after policy has prohibited it | Conformance failure |
| A peer lacks PQ SVID signing support but has an approved, narrowly scoped transition exception | Accept only within the exception; otherwise deny |
| Runtime telemetry is stale, from another workload, another connection or another build | Deny |
| A direct network path bypasses the ADAE enforcement proxy | Report as an out-of-boundary deployment gap; do not claim ADAE blocked it |

The red-team corpus must also test concurrency, certificate/key rotation, policy rollover, process restarts, time skew, partial deployment, split-brain policy replicas, stale caches and revocation races.

## 8. Implementation phases and release gates

### Phase 0 — policy and inventory (this proposal)

Publish the threat model, crypto inventory, policy semantics, migration boundaries, non-goals and deterministic test plan. No runtime protection claim.

### Phase 1 — policy schema and verifier

Implement a versioned schema, signature verification, monotonic policy epoch, purpose-specific algorithm allowlists, expiry, approval evidence and stable denial reason codes. Add independent Python and Go verification tests. Fuzz parsers and policy update/rollback paths.

**Gate:** invalid, stale, downgraded or agent-authored policy cannot authorize a protected operation.

### Phase 2 — TLS PQ runtime assurance

Build a separate Go or trusted-proxy measurement adapter for TLS 1.3 negotiated groups, integrate a supported SPIRE configuration, and exercise two independent workloads over live SPIRE. Verify the group on both ends, capture authenticated evidence, force downgrade/fallback cases, and prove that ADAE denies before tool/deployment dispatch.

**Gate:** every PQ-required test either proves the negotiated permitted group or fails closed; no test may pass solely because a config file contains a PQ group.

### Phase 3 — PQ application-signature profile

Prototype versioned ML-DSA-signed delegation, revocation and evidence using RFC 9964 JOSE/COSE serialization. Add cross-language Python/Go vectors, key lifecycle, algorithm confusion, tamper, rotation, historical verification and replay tests. Keep legacy profile handling explicit.

**Gate:** Python and Go implementations agree on every vector; PQ-required policies reject classical-only and ambiguous signature paths.

### Phase 4 — supply-chain and deployment guard

Bind the crypto policy to dependency locks, provider/module digests, SBOM, build provenance, container/image digests and deployed configuration. Add approval separation, protected CI checks and rollback-resistant evidence. Test approved and malicious agent-generated change sets.

**Gate:** unauthorized crypto modifications cannot reach a protected release/deployment action through the ADAE gateway.

### Phase 5 — external interoperability and assessment

Publish the corpus and adapter contract; run independent implementations and version-pinned OpenSSL, Go, SPIRE and cloud/workload environments. Invite external security engineers to reproduce results. Record unsupported combinations, performance overhead, false denies, bypass boundaries and all residual risks.

**Gate:** publish reproducible evidence tied to exact commits, tool versions, provider builds, negotiated groups and test results. No certification or agency authorization is implied.

## 9. Required evidence schema

A future `CryptoAssuranceEvidence` record should bind, at minimum:

- schema/profile version and stable event identifier;
- tenant, workload SPIFFE ID, trust domain and delegation-chain digest;
- policy ID, epoch, signed-policy digest and approval digests;
- protected action, target, environment, artifact digest and configuration digest;
- TLS version, actual negotiated group, peer identity and connection/session generation where TLS is involved;
- signature algorithm/key identifier and verification result where signed objects are involved;
- crypto provider/module identity, version and digest;
- adapter identity, attestation source, observation timestamp and freshness bound;
- decision (`allow`/`deny`), stable reason code, downstream-invoked boolean and linked evidence digest.

No private key, shared secret, raw credential, bearer token or secret configuration value belongs in this record.

## 10. Acceptance criteria before marketing this capability

ADAE may say it **enforces a PQ cryptographic policy on protected paths** only after Phases 1–4 pass their gates and the published evaluator reproduces the results.

ADAE may say it **supports a specified PQ/T TLS profile** only when an exact supported environment has live handshake evidence proving the negotiated group and downgrade rejection.

ADAE may say it **verifies a PQ-signed ADAE profile** only after the versioned application signature profile, independent verifier and cross-language conformance suite pass.

ADAE must not claim “quantum-proof,” “unbreakable,” blanket protection for all AI agents, FIPS validation, government approval, IETF endorsement or production certification without the separate evidence and authority required for each claim.

## 11. Open design decisions

Resolve these through a documented threat-model and interoperability review before implementation:

1. Which environments require hybrid TLS now, and which permit time-limited compatibility exceptions?
2. Which application-signature profile and parameter sets are required for delegation, revocation and long-lived evidence?
3. What independently trusted host/proxy measurement mechanism will supply negotiated-group and provider measurements?
4. How will crypto-policy signing keys be bootstrapped, held, rotated and revoked independently of the governed agents?
5. How will customer-specific FIPS module requirements be represented without claiming validation by association?
6. Which SPIRE and language/runtime releases are tested and supported?

**Disposition:** create this as a public design-review milestone. Do not merge an implementation or make a security-product claim until the release gates above are met and the exact evidence is published.
