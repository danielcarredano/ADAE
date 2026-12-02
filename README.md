# Agent Delegation Attestation Engine — Ledger and Trust Adapters

> **ADAE 0.21.0 open-protocol integration candidate — 2 December 2026.** Licensed under Apache-2.0. This branch integrates the distributed 0.20 runtime with a single server-validated v4 action-acceptance path, scoped cascading revocation, dual-layer identity proof, signed receipts, tamper-evident provenance, and cross-organization responsibility binding. It is an engineering candidate, not a security certification or a customer production release. See [the 0.21 verification record](docs/verification-record-2026-12-02-adae-021-integration-hardening.md) for tested scope and remaining external gates.

This repository contains the Agent Delegation Attestation Engine (ADAE): an open, dual-layer (network + application) multi-hop delegation attestation and cascading-revocation layer with independently verifiable provenance and liability binding. It combines a PostgreSQL-backed acceptance/revocation ledger, MCP authorization gateway, Cloudflare trust coordinator, customer-host runtime, SPIRE JWT/X.509 identity integrations, receipt/transparency evidence, and reference simulators. The administrator dashboard and reference payment/cloud actions are explicitly local demonstrations; production adapters and host identity integration remain deployment responsibilities.

## Local validation entrypoints

```bash
# Existing 0.20 distributed-runtime conformance profiles
adae-conformance --profile spiffe-jwt-svid
adae-conformance --profile delegation-chain
adae-conformance --profile cross-layer-binding
adae-conformance --profile revocation-freshness
adae-conformance --profile revocation-event

# 0.21 protocol-vector and red-team suites
adae-conformance-021 check-vectors
adae-conformance-021 run --target local --report conformance-report.json
adae-redteam --bootstrap --report redteam-report.json
```

The 0.20 and 0.21 commands are intentionally separate so the new protocol vectors do not silently replace the existing distributed-runtime conformance profiles.

### Self-hosted security-engineer evaluation

To let an independent engineer reproduce the database-backed tests and adversarial checks on their own machine, run `scripts/evaluate_security_engineers.sh`. It starts a private, disposable PostgreSQL 17.12 container, runs the full Python/PostgreSQL and conformance verification, the migrated-schema integration suite and the red-team harness, writes a hashed machine-readable report under `build/security-engineer-eval/`, and removes the database/container on exit. It requires Docker Compose but no cloud accounts or production credentials. See [the security-engineer evaluation guide](docs/security-engineer-evaluation.md).

The optional dashboard remains a visual local simulation with an in-memory fixture ledger and synthetic workload identity; it is not the production host or proof of live SPIFFE authentication.

### Independent Go verifier (0.23 interoperability work)

The repository now includes an experimental, separately implemented Go verifier for `adae-delegation/1` signed chains, `adae-cross-layer-binding/1` SPIFFE-to-application binding, `ada-revocation/1` signed events and a local cascading-impact graph, plus `adae-revocation-ack/1` consumer acknowledgement/freshness checks. The signed-event and graph test record is [preserved here](docs/benchmark-evidence/2026-12-02/go-revocation-event-cascade-v1.json). It uses Go Ed25519, the official SPIFFE Go SDK for X.509-SVID/JWT-SVID verification, and a pinned RFC 8785 JCS implementation; it does not call the Python verifier. The cross-layer tests create a real local mTLS handshake, verify JWT-SVID and X.509-SVID credentials, and compare a shared binding digest with Python. Run the package independently:

```bash
cd interop/go
go test -count=1 ./...
go vet ./...
go run ./cmd/adae-verify -input testdata/three-hop-valid-request.json
go run ./cmd/adae-verify --profile revocation-freshness -input revocation-probe.json
go run ./cmd/adae-verify --profile revocation-event -input revocation-event-probe.json
```

The Go suite checks all 16 published delegation and 9 attenuation vectors, along with the 35 published revocation-freshness probes (22 Ed25519 acknowledgement JWS cases and 13 database-watermark freshness cases), parser, signature, canonicalization and tamper regressions. It now also checks all 33 signed revocation-event vectors, and graph tests cover root/child/key dependency cascades, cycle/tenant/JTI rejection and mutation of verified claims. The local 2026-12-02 Go run passed all 35 revocation probes and standalone CLI smoke tests for a valid signed acknowledgement, a fresh consumer watermark and a tampered-signature rejection; see [`go-revocation-freshness-v1.json`](docs/benchmark-evidence/2026-12-02/go-revocation-freshness-v1.json). Run an individual revocation probe using `go run ./cmd/adae-verify --profile revocation-freshness -input revocation-probe.json`. The event verifier binds `ada-revocation/1` JWS to a host-selected authority key, tenant, target, reason and effective time; `ComputeRevocationCascade` evaluates a local delegation parent/dependency graph. Neither performs scoped `adae-revocation-request/1` authority checks, atomic event-JTI persistence, consumer delivery, acknowledgement consumption or cross-process revocation propagation. A shared vector verifies that Go and Python produce identical cross-layer binding digests. The disposable live SPIRE script additionally runs the Go verifier against the actual Workload API socket with separate UID-attested server/client workloads, fetches the client's JWT-SVID, verifies peer identity on the live TLS server connection, and rejects reliance on caller-supplied identity headers. See the recorded [live Go/SPIRE evidence](docs/benchmark-evidence/2026-12-02/live-spire-go-cross-layer-v1.json). This is still an experimental interoperability slice: the host must supply genuine TLS connection state, authenticated application principal, trusted roots and fresh SPIFFE bundle sources. The live harness uses a fixed trusted application-principal fixture rather than OAuth. It does not yet independently implement live cascading revocation, atomic replay/budget state, receipts, transparency witnesses or responsibility statements. See [the Go verifier guide](interop/go/README.md) and [the 0.23 interoperability record](docs/independent-implementation-go-v1.md).

## Open protocol, specification and governance

ADAE is released under the [Apache License 2.0](LICENSE), with project notices in [NOTICE](NOTICE). The complete 0.21 composition is documented in the [ADAE 0.21 dual-layer attestation and cascading-revocation profile](docs/protocol-profile-adae-021-v1.md). The application delegation envelope remains separately specified as [`adae-delegation/1`](docs/protocol-profile-adae-delegation-v1.md).

The implementation status and residual risks are in the [threat model](docs/threat-model.md); the [standards alignment](docs/standards-alignment.md) describes alignment, not certification. Review the [security policy](SECURITY.md), [contribution guide](CONTRIBUTING.md), and [code of conduct](CODE_OF_CONDUCT.md) before contributing or reporting a vulnerability.

Independent implementers can run the [0.21 conformance corpus](conformance/PROFILE.md). Its per-file hashes, suite counts and vector IDs are recorded in [`conformance/manifest.json`](conformance/manifest.json) and checked by `python tools/check_021_conformance_manifest.py`. The Python package is the reference implementation and SDK; the HTTP adapter contract permits other languages to test against the same vectors.


## Transaction model

ADAE 0.21 uses one server-validated action-acceptance path: `PostgresLedger.accept_request()` calls `public.ada_accept_action_v4(jsonb)`. The caller supplies signed delegation envelopes, a one-time proof identifier, and the last revocation epoch it observed; it does **not** supply trusted digest/ceiling records or a list of 