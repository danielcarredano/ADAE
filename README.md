<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:f0ba13a1fc85f2ffe9dd1abac385de415acdfc417646711b520f48bf385e964b -->

# Agent Delegation Attestation Engine (ADAE)

ADAE is an open source reference implementation for giving a software agent limited authority to act, revoking that authority across a delegation chain, and verifying the resulting evidence. It connects verified workload identity with signed application delegation. The PostgreSQL ledger enforces action scope, replay protection and spend limits, and the execution gateway rechecks authorization before a tool runs.

**Status:** Ready for independent technical review. The repository contains a local integration lab and repeatable checks. It does not establish production readiness for any deployment.

## Quickstart

With Git, Make and Docker Compose:

```sh
git clone https://github.com/danielcarredano/ADAE.git
cd ADAE
make quickstart
```

Open <http://127.0.0.1:8765> for the dashboard. It uses an in-memory ledger, synthetic identity and simulated actions. Compose also starts PostgreSQL and applies the schema for local development. Press Ctrl-C and run `make down` to stop the stack and keep the database volume.

## Download and verify a release

[v0.21.1 release notes and downloads](https://github.com/danielcarredano/ADAE/releases/tag/v0.21.1) include the Python wheel, source distribution, CycloneDX SBOM and a Sigstore bundle for each. Follow the [artifact verification instructions](RELEASING.md#verify-a-release) before installing. The package is distributed through [GitHub Releases](https://github.com/danielcarredano/ADAE/releases).

## Independent review

Start with the [threat model](docs/threat-model.md) and the [protocol profile](docs/protocol-profile-adae-021-v1.md). To reproduce the published results, use the [v0.21.1 source tree](https://github.com/danielcarredano/ADAE/tree/v0.21.1) and check out the tag with `git checkout --detach v0.21.1` before running the walkthrough. Include the exact commit in any report.

On Linux x86-64 with Docker, Make, Bash, curl and `sha256sum`, run:

```sh
make delegation-walkthrough
```

The [walkthrough](examples/delegation_walkthrough/README.md) uses separate SPIRE workload identities, mutual TLS, PostgreSQL, an MCP tool and an offline verifier. It exercises a signed delegation, denies execution after ancestor revocation, and verifies a receipt and a checkpoint signed by a synthetic witness. First run requires downloads; the test uses disposable containers and saves evidence in `build/delegation-walkthrough/`.

Review one action from ingress to evidence. Check which identity and policy inputs the verifier trusts, where nonce and spend are committed, what revocation can still stop, and what the offline verifier can independently establish.

- **Protocol and interoperability:** [Delegation envelope](docs/protocol-profile-adae-delegation-v1.md), [experimental signed argument-constraint companion](docs/protocol-profile-adae-argument-constraints-v1.md) and [offline vectors](conformance/argument-constraints-v1/vectors.json), [ledger state machine](docs/ledger-state-machine.md), [conformance suites](CONFORMANCE.md), [experimental Go verifier](interop/go/README.md).
- **Implementation boundaries:** [Identity binding](docs/cross-layer-identity-and-spire-workload-api-v1.md), [execution enforcement](docs/execution-enforcement-v1.md), [witnessed evidence](docs/witnessed-evidence-v1.md), [responsibility binding](docs/responsibility-binding-v1.md).
- **Reporting:** Include the revision, environment, expected invariant and observed result. Use [SECURITY.md](SECURITY.md) for confidential findings and [CONTRIBUTING.md](CONTRIBUTING.md) for other feedback. Report reproducible non-security bugs through [GitHub Issues](https://github.com/danielcarredano/ADAE/issues).

## Verification status

For [`v0.21.1`](https://github.com/danielcarredano/ADAE/releases/tag/v0.21.1) at [`553217b`](https://github.com/danielcarredano/ADAE/commit/553217b047dcac412ea0644f3cad86addd9d89760dc8a377c482287693fc2ff4), [GitHub CI](https://github.com/danielcarredano/ADAE/actions/runs/47246453727), [conformance and red team](https://github.com/danielcarredano/ADAE/actions/runs/47240874197), [CodeQL](https://github.com/danielcarredano/ADAE/actions/runs/47240874128), [OpenSSF Scorecard](https://github.com/danielcarredano/ADAE/actions/runs/47240874145), and the [release workflow](https://github.com/danielcarredano/ADAE/actions/runs/47247463397) passed. The manual CI run passed the dependency audit and skipped the pull request dependency review by design. Use [Actions](https://github.com/danielcarredano/ADAE/actions?query=branch%3Amain) for newer runs.

| Review area | Reproduce | What to look for |
| --- | --- | --- |
| Identity, revocation and offline evidence | `make delegation-walkthrough` | An accepted action, a revocation denial before tool dispatch, and offline evidence verification. |
| Ledger, parser and offline checks | [Proof pack guide](proof/README.md): `make proof-pack` | A JSON and Markdown scorecard in `build/proof-pack/`, including test outcomes and timings. |
| SPIRE CA rollover under load | [Live SPIRE runner](scripts/run_live_spire_independent_workloads.sh) or hosted CI | Signed requests during CA overlap, spend exhaustion, denial after ancestor revocation, and certificate checks after CA pruning. |
| Depth, clock skew and crash recovery | [Ledger state machine and reproduction steps](docs/ledger-state-machine.md) | Verification at 1, 5 and 10 hops, portable state traces, and single charge recovery after failover during and after commit. |
| Full local evaluator | [Security engineer evaluation guide](docs/security-engineer-evaluation.md) | Fresh PostgreSQL schema, conformance output and the database-backed assurance checks. |

**Evidence limits:** The failover lab uses synchronous PostgreSQL replication with the old primary stopped before promotion. Payment recovery uses a simulated idempotent provider; production reconciliation is a deployment responsibility. The witnesses and trust anchors in the walkthrough are synthetic. The lab does not establish independently operated witness availability, live workload API publication of certificate revocation lists, safety under split brain, or production performance. Signed responsibility records do not establish legal liability.

## Repository map

| Location | Purpose |
| --- | --- |
| [`src/ada_ledger/`](src/ada_ledger/) | Python reference verifier, ledger, execution gateway and host integrations |
| [`database/`](database/), [`migrations/`](migrations/), [`schemas/`](schemas/) | PostgreSQL baseline, ordered upgrades and protocol schemas |
| [`src/adae_conformance/`](src/adae_conformance/), [`conformance/`](conformance/), [`interop/go/`](interop/go/) | Conformance vectors and runners, and a separately implemented Go verifier for selected profiles |
| [`tests/`](tests/), [`proof/`](proof/), [`examples/`](examples/) | Regression tests, reproducible proofs and local walkthroughs |
| [`docs/`](docs/), [`scripts/`](scripts/) | Protocol, threat model, runbooks, historical evidence and utility scripts |
| [`cloudflare/`](cloudflare/), [`supabase/`](supabase/), [`infra/`](infra/) | Optional deployment adapters and infrastructure |

For detailed setup, API examples and earlier validation results, see the [reference guide](docs/reference-guide.md). For host configuration, start with the [production integration guide](docs/production-host-integration-v1.md).

## Project policies

[Apache License 2.0](LICENSE) · [Notices](NOTICE) · [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Security policy](SECURITY.md) · [Release guide](RELEASING.md) · [Conformance asset licensing](CONFORMANCE-LICENSES.md)

## Standards and community review

ADAE is an independent protocol proposal. It is not an IETF standard, an IETF Working Group document, or a SPIFFE/SPIRE-endorsed project. See the [standards alignment guide](docs/standards-alignment.md) for related specifications and the current interoperability limits.

<!-- /coderabbit-ai-generated:v1 -->
