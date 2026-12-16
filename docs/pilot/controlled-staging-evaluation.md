# ADAE controlled staging evaluation

**Document status:** Proposed customer evaluation protocol  
**Intended use:** Paid, customer-controlled, non-production technical evaluation  
**Not a production authorization:** This document does not certify ADAE, authorize live side effects, or establish that a customer environment has been deployed.

## 1. Purpose and decision

The first customer engagement should establish whether ADAE's delegation, identity-binding, revocation, and evidence controls integrate correctly with one customer's non-production agent workload. It should produce reproducible, customer-reviewable results and a bounded integration plan.

The engagement is a **staging evaluation**, not permission to put ADAE in front of production agents, payment systems, cloud control planes, or other live side-effecting tools. Run synthetic workloads or customer-approved sandbox services only. Keep production credentials, production trust roots, and production data out of scope.

A paid evaluation should have a written statement of work that identifies the customer environment, test identities, allowed actions, acceptance criteria, responsibilities, evidence handling, stop conditions, and final decision authority.

### Entry gates

Do not start a customer environment integration until all of the following are true:

- The governance/release hardening change in [PR #35](https://github.com/danielcarredano/ADAE/pull/35) has received approval from a genuinely independent human reviewer and has been merged through the repository's approved process. An owner-controlled alternate account or automated review is not independent approval.
- Required CI, CodeQL, dependency, packaging, and conformance checks pass on the exact commit selected for evaluation.
- A versioned release artifact has been published through the verified release process. The customer receives the exact version, commit, artifact hashes, and verification instructions. Do not base a customer evaluation on an unreviewed feature branch or an unverified package.
- The customer has approved a written scope, staging environment, test plan, change window, data-handling rules, and rollback/stop authority.
- The customer has reviewed the product boundary in [Production Host Integration v1](../production-host-integration-v1.md) and accepts that ADAE is an integration library, not a managed production service.

A successful repository test run is not a substitute for any of these gates.

## 2. Recommended initial scope

Keep the first evaluation narrow:

| Dimension | Initial evaluation boundary |
|---|---|
| Workload | One customer-selected agent application and one controlled executor path |
| Identity | One test OIDC issuer/client and one dedicated non-production SPIFFE trust domain |
| Delegation | A bounded multi-hop chain with explicit subject, audience, resource, action, and attenuation limits |
| Transport | Customer staging mTLS and the customer's approved workload identity source |
| Ledger | A dedicated, disposable or customer-approved non-production PostgreSQL database and tenant |
| Actions | Synthetic actions or calls to a customer sandbox with durable idempotency |
| Revocation | ADAE durable revocation, request denial, evidence capture, and connection behavior in the agreed test topology |
| Evidence | Exported receipts/revocation evidence, offline verification output, test logs, hashes, and an issue register |
| Side effects | No production side effects, no real funds movement, no production cloud changes |

Do not add a second application, additional trust domains, multi-region operation, production data, or a live control-plane adapter during the first evaluation unless it is separately approved and estimated.

## 3. Customer prerequisites

The customer owns and provisions its environment. ADAE does not create customer cloud resources, configure the IdP, enroll customer SPIRE workloads, apply customer database migrations, or provision customer keys on the customer's behalf.

Before kickoff, the customer should provide:

1. **Technical owners.** A security engineering lead with authority to approve the test plan, an identity/SPIRE owner, a database/platform owner, and an application/adapter owner.
2. **Isolated environment.** A dedicated staging account/project or equivalent boundary, isolated network path, test tenant, and a named environment owner. Production trust roots and production credentials must not be mounted into this environment.
3. **OIDC test configuration.** Fixed issuer and JWKS endpoint, test client, exact resource audience, tenant/client/scope claim mapping, short-lived test tokens, and a way to rotate or disable test signing keys.
4. **SPIFFE/SPIRE configuration.** A dedicated trust domain, separately registered server/client or executor workload identities, the supported Workload API access path, an authenticated trust-bundle distribution path, and an agreed identity rotation procedure.
5. **Database.** A supported PostgreSQL deployment with TLS certificate validation, a dedicated ADAE database/tenant, reviewed migrations, least-privilege service grants, tenant RLS, backup/restore capability, and access to sanitized logs.
6. **Durable signer.** A customer-approved signer implementing the required ADAE signing interface, with private key custody remaining in the customer's secret manager or signing service. Validate the specific KMS/HSM algorithm and API compatibility before committing to it.
7. **Sandbox executor.** A customer-owned adapter that accepts only explicit action/audience/resource allowlists, revalidates parameter schemas, passes a stable idempotency key downstream, enforces independent limits, and supports reconciliation of indeterminate outcomes.
8. **Operations.** A test window, monitoring/log access, named stop authority, incident contact, and documented rollback procedure.

Never send private keys, API tokens, database passwords, or other secrets in email, pull-request comments, test reports, or this document. Provision secrets through the customer's approved secret-management workflow.

## 4. Responsibilities

### ADAE team

- Supply the reviewed versioned package, source commit, artifact hashes, release verification instructions, integration guide, supported configuration matrix, and known-limitations register.
- Help map the customer's OIDC claims, workload identities, database roles, and sandbox adapter contract to ADAE's documented interfaces.
- Agree the test plan and expected verdicts before the tests run.
- Run or jointly witness the agreed acceptance tests and retain sanitized logs, report hashes, and deviations.
- Explain every failed, skipped, or not-applicable test. Do not turn a skipped test into a pass.
- Produce a final findings report and bounded remediation/integration backlog.

### Customer

- Own the staging environment, access controls, identity provider, SPIRE deployment, database, durable signer, sandbox credentials, application adapter, monitoring, and backups.
- Decide which test identities, resources, and synthetic actions are authorized.
- Approve the test plan and change window, observe tests where required, and exercise stop/rollback authority.
- Review the evidence independently and make the final decision about any later production deployment.

## 5. Acceptance plan

Record each case as **Pass**, **Fail**, **Blocked**, or **Not run**, with a test identifier, exact package/commit, environment identifier, timestamp, evidence path, and reviewer. Agree any customer-specific numeric performance thresholds before testing; local-lab latency is not a customer SLO.

| ID | Test | Acceptance condition |
|---|---|---|
| A1 | Startup/configuration | Missing, malformed, or inconsistent required issuer, audience, trust, signer, database, or adapter configuration prevents protected startup. |
| A2 | OIDC validation | Wrong issuer, audience, tenant, client, scope, expiry, signature, or key state is rejected. Test-key rotation is observed according to the agreed short-lived-token policy. |
| A3 | Workload identity | Expected SPIFFE identity and audience are accepted; wrong trust domain, identity, audience, expired/stale material, or unavailable identity source fails closed. |
| A4 | Cross-layer binding | The application identity and transport/workload identity are bound as configured. Forged identity headers or forwarded identity metadata cannot override the cryptographically verified peer. |
| A5 | Delegation attenuation | A valid chain within the agreed depth and scope is accepted. Widened action/resource/audience scope, expired hops, altered binding, and exceeded call/spend ceilings are rejected. |
| A6 | Replay and concurrency | Replayed nonce/action receipt and concurrent duplicate claims do not produce duplicate protected execution. |
| A7 | Durable revocation | A revoked delegation/certificate subject is denied according to the configured ADAE revocation path; the test records request denial, active-connection behavior where supported, and the committed revocation epoch. |
| A8 | Evidence integrity | A valid evidence package verifies offline against the agreed trust policy. Tampered payloads, incorrect trust roots, wrong tenant/resource policy, or invalid signatures fail verification. |
| A9 | Adapter safety | Only the explicitly registered sandbox action and audience are callable. Stable idempotency is preserved. Timeouts/indeterminate outcomes require reconciliation and are not silently replayed. |
| A10 | Failure behavior | Loss or staleness of required identity, database, signer, or policy dependencies blocks protected execution. Recovery does not duplicate an uncertain side effect. |
| A11 | Tenant isolation | Cross-tenant reads, writes, claims, and evidence access are denied under the customer's staging roles/RLS policy. |
| A12 | Operations | The customer can observe decisions, correlate evidence, restore the staging database from backup, and execute the agreed stop/rollback procedure. |

### Revocation and CRL distinction

The local SPIRE 1.16.0 exercise has demonstrated ADAE durable certificate-fingerprint revocation and application-level denial/connection teardown in its disposable lab. That run published zero CRLs. It therefore does **not** prove native SPIRE Workload API CRL publication or TLS-layer CRL rejection.

For this evaluation, report ADAE durable revocation separately from native X.509 CRL enforcement. If the customer's security requirement mandates native CRL enforcement, that requirement is a **separate blocking acceptance gate**: test it against the customer's actual supported SPIRE version, Workload API behavior, TLS listener, and certificate chain before claiming it passes. Do not infer a pass from the local durable-revocation test.

### PQC / post-quantum scope

PQC is not part of the initial production acceptance claim. The ML-DSA observer/transport work and crypto-policy gate remain experimental until separately integrated, independently reviewed, and verified end to end in a controlled environment. The current evidence does not establish production ML-DSA enforcement, hybrid/PQ TLS enforcement, CNSA 2.0 compliance, FIPS validation, or downgrade resistance in a customer's live agent path.

A later PQC evaluation should be a separate work package with a customer-approved algorithm/profile matrix, downgrade and algorithm-confusion negative tests, key lifecycle/rotation, transport interoperability, policy provenance, fail-closed behavior, and independent evidence review. Until it passes, the customer must not rely on ADAE to enforce post-quantum requirements.

## 6. Test execution sequence

1. **Kickoff and threat boundary.** Confirm the one application, tenant, trust domain, adapter, test identities, data classification, stop authority, and excluded systems. Review the data-flow and trust-boundary diagram.
2. **Read-only integration review.** Review the customer's configuration and adapter contract without using production secrets or executing side effects. Record unresolved prerequisites.
3. **Baseline evaluation.** On the selected release, run \`scripts/evaluate_security_engineers.sh\` in a disposable local environment. Retain its \`evaluation-summary.json\`, logs, benchmark artifacts, red-team report, package version, and hashes. This baseline evaluates the repository/reference implementation, not the customer's deployment.
4. **Customer staging deployment.** The customer deploys the library into its own staging host following the integration guide. Verify schema/migration readiness, TLS, tenant RLS, workload identity, durable signer, and sandbox-only adapter configuration.
5. **Positive and negative acceptance tests.** Run the agreed A1–A12 matrix. Start with non-mutating checks, then synthetic/sandbox actions. Test fail-closed cases and recovery deliberately.
6. **Revocation and evidence review.** Perform the agreed staging revocation drill, export evidence, verify it offline, and reconcile all test verdicts with the customer security lead.
7. **Closeout.** Deliver a signed-off test matrix, exact version/commit and hashes, sanitized logs, failed/blocked/not-run items, risk register, and proposed next-stage plan. Customer security approval is required before any scope expansion.

The optional \`scripts/run_live_spire_independent_workloads.sh\` exercise starts a disposable local SPIRE environment. It is useful as a local reference check; it is not a substitute for testing the customer's actual SPIRE deployment.

## 7. Stop conditions and rollback

Stop protected testing immediately if any of these occur:

- An action reaches a production system or an unapproved resource.
- An identity, tenant, audience, resource, or policy boundary is ambiguous or cannot be verified.
- A supposedly denied replay, widened delegation, revoked identity, or cross-tenant action reaches the sandbox adapter.
- An adapter may have performed an external effect but its outcome is unknown; pause execution and reconcile before retrying.
- Required signer, database, identity, trust-bundle, or revocation state becomes unavailable or stale and protected execution does not fail closed.
- Evidence is missing, unverifiable, unexpectedly exposes secrets, or cannot be tied to the exact package/commit.
- The customer security lead invokes the stop authority.

On stop: disable the test adapter or workload route, preserve sanitized logs and evidence, revoke test credentials/identities where appropriate, reconcile all indeterminate sandbox operations, restore the known-good staging configuration, and record the incident. Do not delete evidence needed to investigate.

## 8. Deliverables and final decision

Use the companion [customer staging acceptance record](customer-staging-acceptance-record.md) to capture the approved environment boundary, entry-gate decisions, A1–A12 results, CRL/PQC limitations, findings, stop/rollback events, and closeout sign-off. Do not put secret values in the record.

The closeout package should contain:

- Scope, architecture/data-flow, assumptions, and threat-boundary record.
- Exact ADAE package version, source commit, artifact hashes, and verification result.
- Customer environment/configuration inventory with secret values redacted.
- A1–A12 test matrix with verdict, timestamp, runner, evidence reference, and reviewer.
- Sanitized evaluator, conformance, red-team, revocation, and offline evidence-verification outputs.
- Findings register with severity, reproduction steps, owner, mitigation, and retest status.
- Known limitations, residual risks, operational runbooks, and proposed next-stage plan.

The outcome is one of:

- **Accepted for continued non-production integration:** all agreed in-scope tests pass; no unresolved critical/high issue affects the agreed boundary; customer security owner signs the closeout.
- **Conditionally accepted:** only documented, explicitly accepted lower-severity issues remain, each with an owner and remediation date; no failed security boundary is waived.
- **Not accepted:** a required security boundary fails, evidence is insufficient, or prerequisites/controls are not met. Stop expansion until remediated and retested.

A staging acceptance is not production authorization. Production deployment requires a new customer change approval, production-specific threat model, independent security review/penetration testing, tested backup/restore and incident response, live revocation/CRL policy validation where required, measured customer-scale performance, and explicit authorization for each live side-effecting adapter.

## 9. Commercial and change control

The parties should agree the fee, evaluation period, named deliverables, support expectations, environment costs, data retention/deletion requirements, confidentiality, responsibility allocation, and change-control process in a separate signed statement of work. This technical protocol does not set a price or create a services commitment.

Any request to add production data, live funds movement, production cloud APIs, another tenant/trust domain, multi-region resilience, custom PQC enforcement, or a new vendor integration is a scope change. Reassess risk, acceptance criteria, and effort before proceeding.
