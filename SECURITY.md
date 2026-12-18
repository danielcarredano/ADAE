# Security Policy

ADAE (Agent Delegation Attestation Engine) is security software: it decides whether an AI agent may act on delegated authority, enforces revocation, and records evidence. We take reports about it seriously and we are grateful to the people who send them.

## Project status

ADAE is **alpha** software. It has not had an independent security audit. Do not rely on it as the only control protecting money, production infrastructure, or regulated data. The known gaps are listed in [`docs/threat-model.md`](docs/threat-model.md) under "Residual risks".

## Supported versions

| Version | Supported |
|---|---|
| Latest tagged release | Supported for security fixes. Only the most recent tagged release is supported. Support for a release ends when the next one is tagged. |
| `main` branch | Development line; security reports are accepted and fixes may land here first. |
| Unreleased milestone branches | Not production-supported releases. Security reports are welcome, but no release SLA applies until a supported release is tagged. |
| Older unsupported releases | No. Upgrade to the latest supported tagged release. |

Before 1.0, a security fix may change a public API or a wire format when that is the safest fix. The release notes will say so.

## Reporting a vulnerability

**Please do not open a public issue, discussion, or pull request for a security problem.**

Report it privately through GitHub Security Advisories:

1. Go to <https://github.com/danielcarredano/ADAE/security/advisories/new>
   (the repository's **Security** tab → **Advisories** → **Report a vulnerability**).
2. Describe the issue, the affected version or commit, and how to reproduce it. A failing test, a proof-of-concept chain or envelope, or a minimal script helps most.
3. Tell us how you would like to be credited, or that you prefer to stay anonymous.

If you cannot use GitHub Security Advisories, open a public issue that says only "I need a private security contact" with no details, and a maintainer will arrange a private channel.

## What to expect

| Step | Target |
|---|---|
| Acknowledge your report | within 3 business days |
| Initial assessment and severity (CVSS v4.0) | within 10 business days |
| Status updates | at least every 14 days until resolved |
| Fix released and advisory published | within **90 days** of the report |

We follow coordinated disclosure with a **90-day** default deadline. If a fix is ready sooner, we publish sooner. If an issue is being actively exploited, we may publish earlier, with mitigations. If we need more time for a complex fix, we will ask you, explain why, and agree a new date; we will not extend silently. When the deadline passes, you are free to publish your findings.

We request a CVE through GitHub for every confirmed vulnerability that affects a released version, and we credit reporters in the advisory unless they ask us not to.

## Scope

In scope:

- The Python package in `src/ada_ledger/` (delegation verification, revocation, binding, transparency, responsibility records, HTTP message signatures, OIDC / SPIFFE adapters, MCP server and execution gateway, evidence verifier).
- The SQL migrations in `migrations/` and the baseline in `database/baselines/`: privilege escalation, RLS bypass, `search_path` issues, atomicity or race bugs, and ways to bypass revocation or budgets.
- The normative specifications and schemas in `docs/` and `schemas/`, where the specification itself permits an attack.
- This repository's CI and release workflows in `.github/` (for example, a way to tamper with a release or its provenance).

Out of scope:

- The local demo (`python -m ada_ledger.demo`) and the reference simulators (`PaymentReferenceExecutor`, `CloudOperationReferenceExecutor`). They are deliberately unauthenticated and in-memory. A report that they lack authentication is not a vulnerability; a report that they can be mistaken for production components is welcome as a normal issue.
- Vulnerabilities in third-party dependencies that do not affect ADAE's use of them. Report those upstream. Tell us if ADAE needs to raise a minimum version.
- Deployments operated by someone else. Report those to the operator.
- Findings that need a compromised host, a malicious database superuser, or a root of trust the threat model already treats as trusted, unless ADAE claims to defend against that case.
- Denial of service through sheer traffic volume, social engineering, and physical attacks.

## Safe harbor

We will not pursue or support legal action against anyone who, in good faith:

- researches ADAE under this policy, using their own deployments, test data, and accounts;
- avoids privacy violations, data destruction, and service disruption, and does not access or keep other people's data;
- stops and tells us as soon as they reach data or systems that are not their own;
- gives us reasonable time to fix the issue before disclosing it, as described above.

We consider such research authorised under applicable anti-hacking laws (such as the U.S. Computer Fraud and Abuse Act) and exempt from anti-circumvention claims (such as DMCA §1201), and we will say so publicly if anyone challenges it. This safe harbor covers this project only; it cannot authorise testing against systems run by third parties.

## Security-relevant design documents

- [`docs/threat-model.md`](docs/threat-model.md): assets, trust boundaries, adversaries, threats, mitigations, and residual risks.
- [`docs/protocol-profile-adae-delegation-v1.md`](docs/protocol-profile-adae-delegation-v1.md): the normative `adae-delegation/1` envelope.
- [`docs/protocol-profile-adae-021-v1.md`](docs/protocol-profile-adae-021-v1.md): the 0.21 dual-layer composition, cascading revocation, receipts, witnesses and cross-organization responsibility profile.
- [`docs/standards-alignment.md`](docs/standards-alignment.md): how ADAE maps to NIST and IETF work (alignment, not certification).
