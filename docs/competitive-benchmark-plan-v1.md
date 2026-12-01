# ADAE competitive and independent conformance benchmark plan v1

**Status:** benchmark plan; external vendors have not been tested  
**Snapshot date:** 2026-11-30  
**Scope:** agent identity, workload attestation, delegated authority, runtime authorization, revocation, and verifiable execution evidence

## 1. Purpose and rules

ADAE must demonstrate interoperability and measurable security outcomes against public standards, open implementations, and commercial products. The benchmark must be reproducible and fair. Passing ADAE's own tests is not evidence that ADAE outperforms another vendor.

This plan distinguishes four kinds of evidence:

1. **Normative conformance:** behavior required by a published RFC or stable specification.
2. **Draft-profile alignment:** behavior mapped to a version-pinned IETF Internet-Draft. Draft results are labeled as draft alignment, never final standards certification.
3. **Black-box product test:** observed behavior in a vendor-approved, isolated test tenant, using that vendor's supported integration surface.
4. **Documented capability:** a vendor-published capability that has not been independently exercised. Documentation is not reported as a test pass.

Only isolated lab tenants, synthetic identities, dummy tools and non-production resources may be used. No test may access real customer data, invoke production side effects, or bypass a vendor's access controls. Vendor systems are tested only with written permission or under their published testing terms.

## 2. Standards and external test baselines

### SPIFFE / SPIRE

Use the stable SPIFFE ID, X.509-SVID and JWT-SVID specifications as the workload identity foundation. The existing `adae.spiffe-jwt-svid.v1` suite is the first profile, not a complete SPIFFE/SPIRE implementation certification.

Official references:
- [SPIFFE specifications](https://spiffe.io/docs/latest/spiffe-specs/)
- [JWT-SVID](https://spiffe.io/docs/latest/spiffe-specs/jwt-svid/)
- [SPIRE](https://spiffe.io/docs/latest/spire-about/)

### IETF WIMSE and AI Identity Management System

The WIMSE working group has active drafts for architecture, identifiers, workload credentials, mTLS, workload proof tokens, and HTTP signatures. The WIMSE AI Identity Management System (AIMS) document is an active Internet-Draft, not a final RFC. Pin the exact draft revision for every draft-alignment test and rerun when the draft changes.

AIMS describes a layered model: identifiers, credentials, provisioning, authentication, authorization, monitoring/observability/remediation, and policy. It calls for durable, tamper-evident audit records and reconstructable execution chains. ADAE should publish a traceable implementation and test mapping to those layers.

References:
- [WIMSE working-group documents](https://datatracker.ietf.org/wg/wimse/documents/)
- [AI Identity Management System draft](https://datatracker.ietf.org/doc/draft-ietf-wimse-aims/)
- [WIMSE HTTP Signatures draft](https://datatracker.ietf.org/doc/draft-ietf-wimse-http-signature/)

### Model Context Protocol

ADAE exposes an MCP server and now runs a scoped subset of the official Model Context Protocol conformance framework in CI. The upstream runner is pinned to `@modelcontextprotocol/conformance@0.1.11`. The loopback-only test host uses a synthetic bearer verifier and a backend that refuses authorization/revocation calls. On the verified CI head, the official `server-initialize` and `tools-list` scenarios each passed **1/1 with zero warnings**.

This is not a full MCP server-suite result. Tool invocation, resources, prompts, OAuth authorization-server flows, and live authentication are not yet part of this protocol gate. The official framework validates protocol behavior and wire JSON-RPC; it does not prove ADAE identity, delegation, revocation, or execution security. Keep ADAE-specific attacks in separate security profiles.

Reference:
- [Official MCP conformance framework](https://github.com/modelcontextprotocol/conformance)
- [MCP conformance SDK integration guide](https://github.com/modelcontextprotocol/conformance/blob/main/SDK_INTEGRATION.md)
- [MCP authorization specification (2025-11-25)](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)

### OAuth / OpenID

Use RFC 8693 Token Exchange and the applicable OAuth/OIDC/MCP profiles for token subject/actor binding, audience restriction, client authentication, authorization code security, and credential exchange.

The OpenID Foundation offers an open-source conformance suite for supported OpenID profiles. Its public documentation says the suite is free to use, while certification has a fee. It also regression-tests its suite against vendor cloud environments. This is a strong model for public reproducibility. However, the OpenID suite is not a universal certification suite for arbitrary agent gateways; select only plans that match the exact OAuth/OIDC role and profile ADAE implements.

References:
- [OpenID conformance suite](https://openid.net/certification/about-conformance-suite/)
- [OpenID certification](https://openid.net/certification/)
- [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)
- [MCP authorization specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)

### OWASP agentic security

Map the red-team catalog to the OWASP Top 10 for Agentic Applications 2026, especially:
- ASI03 Identity and Privilege Abuse
- ASI07 Insecure Inter-Agent Communication
- ASI10 Rogue Agents
- ASI02 Tool Misuse and Exploitation
- ASI04 Agentic Supply Chain Vulnerabilities

ASI03 directly identifies unscoped privilege inheritance, memory-based credential retention, cross-agent confused-deputy behavior, time-of-check/time-of-use failures, and synthetic identity injection. Those become explicit ADAE scenarios rather than vague security claims.

References:
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [OWASP ASI03 Identity and Privilege Abuse](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/)

## 3. Competitive landscape (documented capability, not test result)

| Platform | Publicly documented focus | ADAE benchmark / integration angle |
|---|---|---|
| Google Cloud Agent Identity | SPIFFE-based agent identity, strongly attested identity, X.509 certificates, delegated identity and an auth manager for credentials | Test identity provenance, delegated user context, cross-cloud/action authorization and independent execution evidence |
| AWS Bedrock AgentCore Identity | Agent workload identities, authentication/authorization, credential providers, consent portal and inbound JWT authorizer | Test portability across non-AWS workloads, independent revocation/authorization evidence and execution-bound receipts |
| Microsoft Entra Agent ID | Agent identity constructs, blueprints, OAuth flows, governance, lifecycle, Conditional Access and agent administration | Test integration as an identity authority while ADAE handles per-action delegation verification, durable revocation and evidence |
| Aembit IAM for Agentic AI | Blended agent/user identity, OAuth 2.1 for MCP, per-request credential exchange, JIT scoped access, instant revocation and audit logs | Direct runtime control-plane comparison for MCP authorization, revocation latency, proof of delegated scope and evidence integrity |
| Cyera + Oasis Security | Agentic access management and NHI governance combined with data security; acquisition announced as completed at a reported $1B valuation in September 2026 | Potential strategic competitor/partner in data-aware agent authorization; test external enforcement and audit integration only with approved access |
| Cisco + Astrix Security | Agent/NHI discovery and security capabilities integrated into Cisco's identity/security direction; Astrix announced as part of Cisco and ended standalone new-license sales | Potential ecosystem partner or suite-level competitor; test supported Cisco interfaces rather than a discontinued standalone product |

Vendor product pages and announcements are source material for this landscape table, not evidence that the vendors passed or failed an ADAE scenario. Product maturity, availability, pricing, and interfaces can change; record product version, date, contract tier, region and test configuration for each run.

## 4. Additional independent research baseline

A 2026 IEEE conference paper, *Future-Proofing Identity Security for Agentic AI Systems: Design, Implementation, and Evaluation of an Identity Fabric*, reports a Kubernetes implementation using SPIFFE/SPIRE and mTLS. The paper reports 20/20 delegation-narrowing outcomes, 6/6 abuse-resistance rejections, 23.7 ms mean credential issuance, 17.3 ms mean delegation per hop, 63.1 ms revocation latency, and 203 ms identity overhead in one illustrative end-to-end pipeline. These are the paper authors' reported results, not an independent reproduction by ADAE or a commercial vendor benchmark.

ADAE should reproduce the comparable test dimensions before making performance claims. The comparison must match workload, cryptographic algorithms, cloud/cluster region, network path, concurrency, cache state, persistence durability, and the measurement boundaries. The paper's 203 ms pipeline result is explicitly one illustrative end-to-end run; it should not be compared to a per-operation average.

Reference:
- [IEEE paper and DOI](https://doi.org/10.1109/ICAISET66439.2026.11541783)
- [Author-hosted paper summary](https://www.nileshjaiswal.com/publications/identity-fabric-2026)

## 5. NIST agentic-lifecycle research alignment

NIST NCCoE webinar material on securing the agentic lifecycle identifies six capability areas: agentic identity, persistence/ephemerality, task-scoped contextual authorization, auditability beyond action logging, delegation/accountability, and deterministic versus probabilistic authorization. These materials are useful design input, not a normative NIST certification or mandatory control catalog.

ADAE's roadmap should map each of those six areas to an implementation, test profile, and evidence artifact. In particular, the deterministic authorization boundary must not depend on an LLM's judgment; model-generated signals may inform risk context, but policy and execution acceptance need deterministic verification.

Reference:
- [NIST NCCoE DevSecOps 2026 webinar materials](https://www.nccoe.nist.gov/sites/default/files/2026-10/Complete%20Webinar%20Slides%20-%20DevSecOps%2020261028.pdf)

## 4. ADAE readiness against the AIMS layers

| Layer | Current ADAE state | What remains before enterprise claim |
|---|---|---|
| Identifier | SPIFFE ID parsing and identity binding code; expected SPIFFE identity is configured in the host | Production identity registry, lifecycle ownership, discovery and provisioning integrations |
| Credentials | JWT-SVID verifier and reference file-backed SVID source; OIDC/JWKS and HTTP-signature code paths | Live SPIRE Workload API integration, X.509-SVID support in host, WIMSE WPT profile, secure key custody and measured rotation |
| Provisioning | Not a complete ADAE service today | Enrollment, issuance/federation, renewal, deprovisioning and posture-driven credential changes |
| Authentication | JWT-SVID, OIDC, HTTP message-signature and cross-layer binding modules exist | Production TLS/mTLS peer adapter, end-to-end WIMSE profile and tested identity-source failure handling |
| Authorization | Delegation-chain attenuation, action/resource/audience checks, PostgreSQL authorization backend and atomic action reservation exist | Customer policy adapters, external integration coverage, independent tests and an operational customer host factory |
| Monitoring / remediation | Revocation graph/outbox, freshness logic, evidence and transparency primitives exist | Deployed delivery workers/transports, independent witnesses, alerting, dashboards, support runbooks and measured propagation SLAs |
| Policy / compliance | Versioned code/configuration and ledger-enforced rules exist | Customer-facing policy lifecycle, approval workflows, regulatory mappings, independent assessment and certifications |
| Execution boundary | Durable receipt claim and execution-attempt state machine exist; local reference executors are demonstrations | Real customer adapters, idempotency/reconciliation contracts and production evidence from actual integrated tools |

This is a code/readiness map, not a claim that every code path is operational in a hosted production service. The current deployment work still depends on a dedicated ADAE database, host factory, trusted SPIFFE source, customer-specific adapters and separately provisioned hosting resources.

## 6. Red-team scenario catalog

The next profiles should add tests in these families. Every vector needs a stable ID, attack preconditions, expected decision, severity, source requirement, fixture, cleanup procedure and evidence field.

### Identity and credential validation

- Forged signature, wrong key, unknown or ambiguous `kid`, wrong JWK `use`, unsafe JOSE parameters and algorithm downgrade.
- Wrong subject, trust domain, audience, issuer, token type, expiry, not-before and clock-skew edge cases.
- Key rotation overlap, stale JWKS/bundle, revoked key and compromised issuer.
- X.509-SVID, JWT-SVID and WIMSE WPT proof-of-possession profiles; never infer hardware attestation from a valid bearer token.

### Delegation and confused-deputy resistance

**Implemented static profiles:** `adae.delegation-chain.v1` publishes 29 vectors for parent-bound Ed25519 signatures, trusted-root selection, issuer and child-signer binding, action/resource/audience attenuation, validity bounds, hop/call/spend ceilings, currency, duplicate IDs, principal cycles, strict envelope fields and maximum depth. `adae.cross-layer-binding.v1` adds 17 vectors for SVID/transport peer agreement, audience/expiry, relay-policy enforcement and exact application delegation scope. Its SVID input is a synthetic pre-verified fixture; it exercises the binding function but does not validate live TLS peer extraction or upstream JWT signature verification. See [the delegation profile](delegation-chain-conformance-v1.md) and [cross-layer profile](cross-layer-binding-conformance-v1.md).

**Still required in later integration profiles:**
- Remove, reorder, splice or replay intermediate delegations across multiple tenants and verifier instances.
- Prove that the authenticated transport peer and application principal are the intended pair; reject identity headers that conflict with the live mTLS peer or verified token claims.
- Test confused-deputy relays where a higher-privilege agent receives a request without the original user's delegated authority context.
- Verify the complete chain against live trust-root rotation, policy changes and revocation state at authorization and again at execution.

### Revocation, replay and TOCTOU

- Revoke a parent, child, key, workload or policy while a multi-step action is in flight.
- Revoke after authorization but before execution; execution must re-check the durable receipt and current revocation epoch.
- Replay the same nonce or execution receipt concurrently across separate verifier instances and after process restart.
- Submit stale, missing, out-of-order or forged consumer acknowledgements.
- Delay, drop, duplicate and reorder revocation events; verify bounded retry, dead-letter handling and fail-closed execution.
- Disconnect the identity provider, JWKS source, database or revocation transport at each relevant phase.

### Tenant isolation and edge enforcement

- Cross-tenant token, key, nonce, delegation, receipt, action-chain head and audit-record substitution.
- Direct-origin requests that bypass the edge, spoofed forwarded identity headers, malformed Access assertions and path/method smuggling.
- Verify no data or authorization decision is reused across tenants.

### Execution and audit integrity

- No external side effect without a valid, unconsumed, scope-matching authorization receipt.
- Mutate action, resource, request body, parameter digest, spend/call count or executor identity after approval.
- Replay an execution receipt; simulate timeout/crash after claim and verify an indeterminate result is reconciled rather than blindly retried.
- Modify evidence bytes, chain ordering, audit sequence or Merkle checkpoint; independent verification must detect tampering.
- Verify a complete trace from user/delegator → agent → child agent → tool → resource, including decisions, intermediate calls, and revocation/remediation causes.

## 7. Comparative benchmark methodology

### Adapter model

Use one adapter per system. The adapter translates ADAE's neutral scenario request into the supported vendor API/configuration, creates a test identity/resource, triggers the request, captures the outcome, and cleans up the fixture. The adapter must not receive the expected decision. The runner records only fixed, normalized outcomes; it does not trust arbitrary adapter-supplied report text.

Record for every run:
- Product, edition/tier, region, version/release, API surface and configuration.
- Standard/profile revision and exact scenario corpus SHA-256.
- Whether the behavior was exercised, documented only, unsupported, or not testable.
- Raw request/response evidence in the secured lab, with published reports redacted.

Do not treat unavailable product capabilities as a failed test unless the product explicitly claims that capability. Mark them unsupported/not applicable and keep feature coverage separate from security correctness.

### Performance and reliability measurements

Measure, not estimate:
- Authorization decision latency: p50, p95 and p99.
- Sustainable requests/second and maximum tested concurrency.
- Error rate and fail-open/fail-closed behavior during dependency outages.
- Revocation propagation and time-to-deny: p50/p95/p99.
- Stale-token rejection, replay rejection and cross-instance consistency.
- Audit completeness, evidence verification time, and chain reconstruction completeness.
- Recovery time after database, identity source, queue or process restart.

Run each load scenario at multiple fixed concurrency levels, in the same region and resource class, with warm-up and at least three measured repetitions. Publish raw data, test harness version, environment, exclusions and confidence intervals. No latency or throughput claim is publishable until measured against a named configuration.

### Hard security gates

Regardless of weighted feature scoring:
- A forged identity accepted as trusted is a critical failure.
- A privilege-escalating delegation accepted is a critical failure.
- A revoked or stale authorization accepted after its enforcement deadline is a critical failure.
- A duplicate real side effect caused by replay is a critical failure.
- Cross-tenant disclosure or authorization crossover is a critical failure.
- A critical failure cannot be offset by speed or feature count.

Only after the security gates pass should the suite publish a separate capability score and performance comparison. Have an independent security assessor review the corpus, threat model, fixtures and claims before using a ranking in sales material.

## 8. Proposed execution order

1. **Scoped official MCP protocol gate (implemented):** CI pins `@modelcontextprotocol/conformance@0.1.11` and runs the supported `server-initialize` and `tools-list` scenarios against ADAE's loopback test host. This is not full MCP conformance or certification.
2. **Local identity/delegation/revocation baseline (implemented):** keep the 22 JWT-SVID, 29 delegation-chain, 17 cross-layer binding and 35 revocation acknowledgement/freshness vectors green. The cross-layer profile still uses a synthetic pre-verified SVID fixture; the revocation profile uses synthetic watermark inputs.
3. **PostgreSQL concurrency gates (local and CI verified at commit 7aa5502):** coverage includes independent sessions, duplicate acknowledgement retries, action-versus-revocation linearization, OS-process claim contention, and a hard worker crash after the downstream effect commits but before ADAE receives its ACK. A second process reclaims the expired lease, the stale worker is fenced out, and the downstream test effect remains singular under event-keyed idempotency. GitHub Actions run #111 passed commit `7aa5502`, including 263 Python/PostgreSQL tests, Ruff, compile checks, all 103 vectors and both scoped official MCP scenarios.
4. **Profile 5 — Distributed revocation and replay (partially implemented and locally verified):** deterministic TCP black-hole injection, dropped acknowledgement after consumer commit, delayed acknowledgement, separate worker database pools and independently progressing consumers are now covered. The test proves that one consumer can reach epoch 2 while another remains stale; the stale consumer fails freshness checks until epoch 1 is durably acknowledged, then processes epoch 2. Redelivery does not duplicate the event-keyed test effect. Remaining work: host restart under sustained load, crash injection at every durable boundary, cross-region behavior, larger fan-out, and measured end-to-end event-to-deny propagation across enforcement instances. Use isolated PostgreSQL and idempotent fake side-effect counters; distinguish at-least-once delivery from consumer-side idempotency.
5. **Profile 6 — Live transport identity (partially implemented):** `SpiffeX509SvidVerifier` now builds a bundle-pinned mTLS server context requiring client certificates and extracts the SPIFFE URI SAN from the live `SSLObject`; real local TLS tests reject forged identity headers, wrong workload IDs, server-only EKU, untrusted issuers, expired certificates and missing client certificates. Remaining: real SPIRE Workload API issuance/rotation, production ASGI transport wiring and certificate revocation/freshness. The present verifier is an integration library, not an automatic ASGI middleware or SPIRE client.
6. **Profile 7 — Execution receipt and evidence (partially implemented):** the gateway now revalidates workload identity after durable claim but before adapter invocation; failed revalidation records a known failure and the regression test proves zero adapter side effects. Remaining: broader replay/TOCTOU injection, crash reconciliation at every durable boundary, tamper-evident audit checks and offline evidence verification.
7. **Profile 8 — Standards interop:** implement SPIRE Workload API, X.509-SVID and version-pinned WIMSE WPT/HTTP-signature adapters; add matching conformance plans where available.
8. **External benchmark:** build approved adapters for Google Agent Identity, AWS AgentCore Identity, Microsoft Entra Agent ID, Aembit and later other vendors when test access is available.
9. **Independent validation:** commission a third-party security review and publish a signed report with limitations, versions and reproducible artifacts.

The latest local clean-PostgreSQL run on 2026-12-01 passed 270 tests, including TCP partition/multi-consumer fault coverage, live local mTLS X.509-SVID tests and the pre-side-effect identity revalidation regression; Ruff and compile checks passed. The v1.2 runner reports per-probe latency, p50/p95/p99, target/version/region/environment metadata and the SHA-256 of each profile corpus. `scripts/run_verification.sh` performs a warm-up and configurable repeated runs, then aggregates redacted JSON. This produces a repeatable sequential conformance-latency baseline; it does not yet measure concurrent throughput, cloud-hosted end-to-end latency or third-party vendors.
## 9. Product positioning

The strongest defensible position is **vendor-neutral agent authorization assurance and verifiable execution enforcement**—a layer that can consume identities from SPIFFE, cloud identity platforms and enterprise IdPs, then independently verify delegated scope, revocation freshness, replay protection and execution evidence.

Do not position ADAE today as a drop-in replacement for Entra, AgentCore, Google Agent Identity or Aembit. Those systems provide identity lifecycle, credential brokerage, access gateways or governance capabilities ADAE does not yet provide as a deployed service. Integrating with them gives customers a reason to adopt ADAE without forcing an identity-platform migration.

The long-term moat must be an independently trusted conformance corpus, reproducible adversarial evidence, portable adapters, measured fail-closed behavior, and customer-proven integration depth—not a marketing claim that ADAE is "the best."

## 8. 2026-12-01 execution update

The first live external identity integration in this plan is now complete: ADAE's JWT-SVID and X.509-SVID Workload API clients were exercised against official SPIRE v1.16.0. The run is described in [`spire-x509-live-validation-and-competitive-benchmark-2026-12-01.md`](spire-x509-live-validation-and-competitive-benchmark-2026-12-01.md).

The ADAE-owned corpus ran 22 JWT-SVID, 29 delegation-chain, 17 cross-layer, and 35 revocation-freshness vectors in three repetitions each: 309/309 measured vector executions passed. These are self-authored ADAE reference-verifier results, not independent vendor results.

A full MCP conformance run was also performed rather than limiting the check to the two scenarios used in CI. The active suite contained 30 scenarios: 9 fully passed and 21 failed (11 successful checks and 21 failed checks). The all suite contained 32 scenarios: 9 fully passed and 23 failed (11 successful checks, 23 failed checks, 4 informational checks and 2 warnings). The gaps are catalogued in the execution record. This is not full MCP conformance.

AWS Bedrock AgentCore Identity, Microsoft Entra Agent ID, Google Cloud Agent Identity and Aembit MCP Identity Gateway remain documented-capability comparisons only; no commercial vendor pass/fail is claimed. A fair black-box comparison requires isolated vendor tenants, allowed test resources, credentials and an adapter for each platform. The benchmark must not provision billable resources or touch production systems without explicit approval.
