# Agent Delegation Attestation Engine (ADAE)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/danielcarredano/ADAE/badge)](https://scorecard.dev/viewer/?uri=github.com/danielcarredano/ADAE)

ADAE is an open source reference implementation for giving a software agent limited authority to act, revoking that authority across a delegation chain, and verifying the resulting evidence. It connects verified workload identity with signed application delegation. The PostgreSQL ledger enforces action scope, replay protection and spend limits, and the execution gateway rechecks authorization before a tool runs.

**Status:** Alpha. ADAE has **not** had an independent third-party security audit or protocol review; all test, conformance and CI results in this repository were produced by the project itself. The repository contains a local integration lab and repeatable checks for outside reviewers. It does not establish production readiness for any deployment.

**Start here:** [Protect an MCP server](#protect-an-mcp-server) · [Specification overview](docs/SPEC.md) · [Threat model](docs/threat-model.md) · [Compliance mapping](docs/compliance-mapping.md) (aligned with NIST proposed tenets; not a compliance claim)

## Quickstart

With Git, Make and Docker Compose:

```sh
git clone https://github.com/danielcarredano/ADAE.git
cd ADAE
make quickstart
```

Open <http://127.0.0.1:8765> for the dashboard. It uses an in-memory ledger, synthetic identity and simulated actions. Compose also starts PostgreSQL and applies the schema for local development. Press Ctrl-C and run `make down` to stop the stack and keep the database volume.

## Protect an MCP server

[`examples/protect_mcp_server/server.py`](examples/protect_mcp_server/server.py) (about 50 lines) puts an existing tool behind ADAE using the real adapter API: `PostgresMcpAuthorizationBackend`, `ExecutionGateway` and `create_adae_mcp_server`. Agents call `adae_authorize_action` with their signed delegation chain; the tool runs only through `adae_execute_action`, after ADAE rechecks the receipt and revocation. The example needs a migrated PostgreSQL ledger, a host-verified SPIFFE JWT-SVID and your identity provider's token verifier; [a test](tests/test_protect_mcp_server_example.py) keeps it importable and wired. See the [MCP integration guide](docs/mcp-integration-v1.md) for the full contract.

## Supply chain

- **Release artifacts:** [GitHub Releases](https://github.com/danielcarredano/ADAE/releases) (for example [v0.21.4](https://github.com/danielcarredano/ADAE/releases/tag/v0.21.4)) ship the Python wheel and source distribution with a **CycloneDX SBOM** (`sbom.cdx.json`) and a **Sigstore bundle** (`*.sigstore.json`) for each file. The package is not on PyPI.
- **Build provenance:** the [release workflow](.github/workflows/release.yml) records a GitHub build-provenance attestation for each artifact. Verify artifacts, signatures and provenance with the [release verification steps](RELEASING.md#verify-a-release) before installing.
- **CI controls:** every GitHub Action is pinned to a commit SHA; CI runs `pip-audit`, `govulncheck`, dependency review, a Trivy scan of the host image, CodeQL (Python, Go and JavaScript/TypeScript) and [OpenSSF Scorecard](.github/workflows/scorecard.yml), whose results are published to the badge above. [Dependabot](.github/dependabot.yml) opens weekly version-update pull requests for GitHub Actions, Go modules (`interop/go`), npm (`cloudflare/adae-trust-coordinator`) and Docker base images (the root Dockerfiles, `examples/delegation_walkthrough` and `proof`). Python version-update pull requests are off on purpose, because Dependabot cannot regenerate the hash locks. Dependabot security alerts for Python stay on. Python locks are refreshed with `tools/compile-dependency-locks.sh`. The Quickstart `docker-compose.yml` image is pinned by digest, but Dependabot does not update it.

## For reviewers

Outside review is the most useful contribution right now. Start with the [threat model](docs/threat-model.md) and the [protocol profile](docs/protocol-profile-adae-021-v1.md). To reproduce the published results, use the [v0.21.4 source tree](https://github.com/danielcarredano/ADAE/tree/v0.21.4) and check out the tag with `git checkout --detach v0.21.4` before running the walkthrough. Include the exact commit in any report.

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

For [`v0.21.4`](https://github.com/danielcarredano/ADAE/releases/tag/v0.21.4), see the [release workflow runs](https://github.com/danielcarredano/ADAE/actions/workflows/release.yml) and the CI, conformance, CodeQL and Scorecard runs on the tagged commit in [Actions](https://github.com/danielcarredano/ADAE/actions?query=branch%3Amain). Earlier results: for [`v0.21.1`](https://github.com/danielcarredano/ADAE/releases/tag/v0.21.1) at [`553217b`](https://github.com/danielcarredano/ADAE/commit/553217b047dcac412ea0644f3cad86addd9d89760dc8a377c482287693fc2ff4), [GitHub CI](https://github.com/danielcarredano/ADAE/actions/runs/47246453727), [conformance and red team](https://github.com/danielcarredano/ADAE/actions/runs/47240874197), [CodeQL](https://github.com/danielcarredano/ADAE/actions/runs/47240874128), [OpenSSF Scorecard](https://github.com/danielcarredano/ADAE/actions/runs/47240874145), and the [release workflow](https://github.com/danielcarredano/ADAE/actions/runs/47247463397) passed. The manual CI run passed the dependency audit and skipped the pull request dependency review by design.

| Review area | Reproduce | What to look for |
| --- | --- | --- |
| Identity, revocation and offline evidence | `make delegation-walkthrough` | An accepted action, a revocation denial before tool dispatch, and offline evidence verification. |
| Ledger, parser and offline checks | [Proof pack guide](proof/README.md): `make proof-pack` | A JSON and Markdown scorecard in `build/proof-pack/`, including test outcomes and timings. |
| SPIRE CA rollover under load | [Live SPIRE runner](scripts/run_live_spire_independent_workloads.sh) or hosted CI | Signed requests during CA overlap, spend exhaustion, denial after ancestor revocation, and certificate checks after CA pruning. |
| Depth, clock skew and crash recovery | [Ledger state machine and reproduction steps](docs/ledger-state-machine.md) | Verification at 1, 5 and 10 hops, portable state traces, and single charge recovery after failover during and after commit. |
| Full local evaluator | [Security engineer evaluation guide](docs/security-engineer-evaluation.md) | Fresh PostgreSQL schema, conformance output and the database-backed assurance checks. |

**Evidence limits:** The failover lab uses synchronous PostgreSQL replication with the old primary stopped before promotion. Payment recovery uses a simulated idempotent provider; production reconciliation is a deployment responsibility. The witnesses and trust anchors in the walkthrough are synthetic. The lab does not establish independently operated witness availability, live workload API publication of certificate revocation lists, safety under split brain, or production performance. Signed responsibility records do not establish legal liability. No independent third-party audit has been performed; see [threat model R8](docs/threat-model.md#7-residual-risks).

## Known limits

These are design limits of the current release, not bugs. Each is described in the [threat model](docs/threat-model.md#7-residual-risks).

- **No intent judgment (R10):** a call inside the grant that is made for the wrong principal is accepted ([#96](https://github.com/danielcarredano/ADAE/issues/96)).
- **Retries (R11):** a retry signed again with a new `action_jti` looks like a new order and can cause a second side effect; keep `action_jti` stable across retries.
- **Counts across ledgers or tenants (R12):** call and spend counts are kept per tenant and delegation, so they can be doubled unless the deployment maps each audience to one ledger and tenant.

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

ADAE is a project-specific protocol proposal. It is not an IETF standard, an IETF Working Group document, or a SPIFFE/SPIRE-endorsed project. See the [standards alignment guide](docs/standards-alignment.md) for related specifications and the current interoperability limits.

## AI assistance

AI coding and review tools assisted in writing this code and documentation. ADAE has a single maintainer, who is responsible for the code. Changes must pass CI before they merge. Independent human review of changes is not yet in place. See [CONTRIBUTING.md](CONTRIBUTING.md#ai-assistance).
