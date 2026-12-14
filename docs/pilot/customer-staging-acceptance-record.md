# ADAE customer staging evaluation record

Use this record together with the [controlled staging evaluation protocol](controlled-staging-evaluation.md). Complete it jointly with the customer before testing, update verdicts as evidence is collected, and preserve the final signed-off copy with the evaluation evidence.

**Do not enter secrets here.** Record secret-manager references or opaque key identifiers only. Never include private key material, access tokens, database passwords, raw credentials, production identifiers, or sensitive customer data.

## 1. Engagement record

| Field | Value |
|---|---|
| Customer organization | [Complete before kickoff] |
| Evaluation name / reference | [Complete before kickoff] |
| Statement-of-work reference | [Complete before kickoff] |
| ADAE technical owner | [Name / role] |
| Customer security approver | [Name / role] |
| Customer platform / identity owner | [Name / role] |
| Customer application / adapter owner | [Name / role] |
| Evaluation start / end | [Dates] |
| Approved test window | [Date/time/timezone] |
| Stop authority and contact | [Name / role / approved contact method] |

## 2. Exact software and evidence binding

| Field | Value |
|---|---|
| ADAE release version | [Exact version] |
| Source repository commit | [Full commit SHA] |
| Package filename | [Exact filename] |
| Package SHA-256 | [64-character digest] |
| Signature / provenance verification | [Pass / Fail, verifier version, evidence reference] |
| Test harness commit | [Full commit SHA, if separate] |
| Evaluation record revision | [Revision] |
| Evidence bundle location | [Customer-approved path / reference] |

Do not proceed if the installed package cannot be tied to the approved release, source commit, and verification result.

## 3. Approved environment boundary

| Item | Approved value / description |
|---|---|
| Environment name and owner | [Staging environment / owner] |
| Cloud account / project reference | [Non-production identifier only] |
| Network boundary | [Approved network/subnet/security boundary] |
| Customer tenant identifier | [Non-production test tenant] |
| OIDC issuer | [Test issuer URL] |
| OIDC resource audience | [Exact audience] |
| Test client identifier | [Non-secret client ID] |
| SPIFFE trust domain | [Non-production trust domain] |
| ADAE server / executor SPIFFE IDs | [Exact test identities] |
| PostgreSQL version / endpoint reference | [Version and secret-free endpoint reference] |
| Database TLS verification | [Verified CA / verify-full result] |
| Durable signer | [Provider/type and non-secret key ID] |
| Sandbox adapter | [Exact action and audience allowlist] |
| Data classification | [Synthetic / test-only / other explicitly approved class] |
| Production access excluded | [Confirm: Yes / No] |
| Real funds movement excluded | [Confirm: Yes / No] |
| Production cloud changes excluded | [Confirm: Yes / No] |

Record approved configuration references, not secret values. If production data, production trust roots, or production credentials are proposed, stop and revise the scope before proceeding.

## 4. Scope and approved actions

| Action ID | Exact action name | Audience | Resource scope | Sandbox target | Idempotency verified |
|---|---|---|---|---|---|
| [ID] | [Action] | [Audience] | [Resource] | [Sandbox endpoint reference] | [Yes / No] |
| [ID] | [Action] | [Audience] | [Resource] | [Sandbox endpoint reference] | [Yes / No] |

Out-of-scope systems, actions, identities, or data:

- [List explicitly]
- [List explicitly]

## 5. Entry-gate checklist

| Gate | Status | Evidence / owner / notes |
|---|---|---|
| PR #35 independently reviewed and merged | [Pass / Fail / Blocked] | [Evidence] |
| Exact release artifact published and verified | [Pass / Fail / Blocked] | [Evidence] |
| Required CI, CodeQL, dependency, and conformance checks pass | [Pass / Fail / Blocked] | [Evidence] |
| Customer SOW and scope approved | [Pass / Fail / Blocked] | [Reference] |
| Staging boundary and no-production-side-effect rule approved | [Pass / Fail / Blocked] | [Evidence] |
| Customer OIDC test issuer and claim mapping ready | [Pass / Fail / Blocked] | [Evidence] |
| Dedicated SPIFFE identities and trust-bundle path ready | [Pass / Fail / Blocked] | [Evidence] |
| Database, TLS, migrations, grants, and tenant RLS validated | [Pass / Fail / Blocked] | [Evidence] |
| Durable signer and key custody approved | [Pass / Fail / Blocked] | [Evidence] |
| Sandbox adapter allowlist/idempotency/reconciliation validated | [Pass / Fail / Blocked] | [Evidence] |
| Monitoring, backup/restore, stop authority, and rollback ready | [Pass / Fail / Blocked] | [Evidence] |

**Entry decision:** [Approved / Not approved]  
**Customer approver:** [Name / role / date]  
**ADAE approver:** [Name / role / date]

Do not begin protected customer staging tests while a required entry gate is Fail or Blocked.

## 6. Acceptance results

Use only these verdicts: **Pass**, **Fail**, **Blocked**, **Not run**. Every verdict must identify the exact build, environment, test time, runner, evidence reference, and reviewer.

| ID | Test | Verdict | Evidence reference / digest | Notes / issue ID | Reviewer |
|---|---|---|---|---|---|
| A1 | Startup/configuration | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A2 | OIDC validation | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A3 | Workload identity | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A4 | Cross-layer binding | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A5 | Delegation attenuation | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A6 | Replay and concurrency | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A7 | Durable revocation | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A8 | Evidence integrity | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A9 | Adapter safety | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A10 | Failure behavior | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A11 | Tenant isolation | [Verdict] | [Reference] | [Notes] | [Reviewer] |
| A12 | Operations | [Verdict] | [Reference] | [Notes] | [Reviewer] |

### Separate CRL and PQC records

| Capability | Verdict | Exact environment / evidence | Limitation / follow-up |
|---|---|---|---|
| ADAE durable certificate-fingerprint revocation | [Verdict] | [Evidence] | [Notes] |
| Native SPIRE Workload API CRL publication | [Verdict / Not run] | [Evidence] | Must not infer from ADAE durable revocation |
| TLS-layer CRL rejection | [Verdict / Not run] | [Evidence] | Test customer's listener and chain |
| ML-DSA / PQC policy enforcement | [Not in initial scope / separate work package] | [Evidence, if separately approved] | No production claim without independent end-to-end validation |

## 7. Findings and deviations

| Finding ID | Severity | Reproduction / evidence | Customer impact | Owner | Mitigation | Retest verdict |
|---|---|---|---|---|---|---|
| [ID] | [Critical / High / Medium / Low / Info] | [Reference] | [Description] | [Owner] | [Action] | [Verdict] |

Skipped, blocked, or not-run tests must remain visible here or in the acceptance table. Do not silently convert them to Pass.

## 8. Stop / rollback record

| Field | Record |
|---|---|
| Stop condition triggered | [No / Yes; describe] |
| Stop authority | [Name / role] |
| Test adapter/workload disabled | [Evidence] |
| Indeterminate sandbox operations reconciled | [Evidence / not applicable] |
| Test identities / credentials revoked or rotated | [Evidence / not applicable] |
| Staging configuration restored | [Evidence] |
| Evidence preserved and access restricted | [Evidence] |
| Incident / follow-up reference | [Reference / not applicable] |

## 9. Closeout decision

Choose one outcome:

- [ ] **Accepted for continued non-production integration** — all agreed in-scope tests pass; no unresolved critical/high issue affects the agreed boundary; customer security owner approves continuation.
- [ ] **Conditionally accepted** — only documented, explicitly accepted lower-severity issues remain, each with an owner and remediation date; no failed security boundary is waived.
- [ ] **Not accepted** — a required security boundary fails, evidence is insufficient, or prerequisites/controls are not met.

Open issues and conditions:

- [Issue / owner / target date]
- [Issue / owner / target date]

What this approval permits: [Precisely describe the next non-production step.]

What this approval does not permit: **production deployment, production data, live funds movement, production cloud changes, or expanded side effects.** A staging acceptance is not production authorization.

### Sign-off

| Role | Name | Decision | Date |
|---|---|---|---|
| Customer security approver | [Name] | [Approve / Reject] | [Date] |
| Customer platform owner | [Name] | [Acknowledge] | [Date] |
| Customer application owner | [Name] | [Acknowledge] | [Date] |
| ADAE technical owner | [Name] | [Acknowledge] | [Date] |

Sign-off confirms only the recorded non-production evaluation outcome and approved next step. Any production deployment requires a separate decision and approval.
