# Separately written Go interoperability verifier — milestone 0.23

**Status:** experimental reference implementation. **Profiles:** `adae-delegation/1`, `adae-cross-layer-binding/1`, `adae-revocation-request/1`, `adae.revocation-epoch-chain.v1`, `ada-revocation/1`, and `adae-revocation-ack/1`. **Historical test environment:** Go 1.25 with SPIFFE SDK `github.com/spiffe/go-spiffe/v2` v2.9.0. **Evidence date:** 2026-12-02. For current builds, use the toolchain and dependencies in [go.mod](../interop/go/go.mod).

## Purpose

ADAE's Python verifier is the original reference implementation. Independent implementations are needed to detect assumptions shared by one codebase and to let infrastructure teams validate the same signed delegation profile in their own runtime. This Go package is a deliberately separate implementation: it does not call Python, import Python artifacts, or ask the Python verifier for a verdict. It shares only the published JSON test corpus and protocol profile.

## Implemented checks

The Go implementation verifies:

- Strict JSON and duplicate object member rejection, including nested values; an 8 MiB request limit and 64-level JSON nesting limit.
- Exact envelope, payload and public-JWK member sets.
- RFC 8785 JSON Canonicalization Scheme bytes for signatures and envelope commitments.
- Ed25519 signatures, fixed algorithm profile and canonical unpadded base64url.
- Trusted out-of-band root issuer/key, parent digest continuity and the exact parent-delegated child signing key.
- Contiguous hop indexes, root ID continuity, unique delegation IDs and non-cycling principals.
- Validity windows, audience/action/resource membership, depth, and monotonic call/spend/currency ceilings.
- I-JSON safe integer bounds and strict integer syntax; 8 MiB delegation request and 16 KiB JWT-SVID input limits.
- Host-supplied TLS connection evidence: completed TLS 1.2+ handshake, peer certificate and non-empty server-verified client-certificate chain.
- X.509-SVID chain validation against a host-supplied SPIFFE X.509 bundle using the official go-spiffe SDK.
- JWT-SVID signature, SPIFFE subject, audience and expiry validation against a host-supplied SPIFFE JWT bundle using the official go-spiffe SDK.
- Exact equality between the verified JWT-SVID SPIFFE subject and the peer SPIFFE ID in the accepted TLS connection state; the configured service audience must be present, including when the SVID has additional audiences.
- Canonical, trust-domain-bound relay policy; relay permission for the authenticated application principal; equality between that principal and the terminal delegation delegatee.
- Cross-layer evidence and RFC 8785/SHA-256 digests compatible with ADAE's Python `adae-cross-layer-binding/1` reference profile.

The executable accepts a request envelope with `chain`, `expected_root_issuer`, `audience`, `action`, `resource`, `trusted_root_keys`, and deterministic Unix `now`. The expected verdict is not accepted as an input field. A successful result contains the ordered verified delegation IDs.

## Reproduction

From the repository root:

```bash
cd interop/go
go mod verify
go test -count=1 -race -v ./...
go vet ./...
go run ./cmd/adae-verify -input testdata/three-hop-valid-request.json
```

The delegation test suite uses all 16 entries in `conformance/vectors/delegation.json` and all 9 entries in `conformance/vectors/attenuation.json`. Additional tests cover duplicate JSON members, trailing JSON, JCS canonicalization, unpaired surrogate rejection, signature tampering, padded base64url, decimal and null integer values, and rejection of caller-supplied expected verdicts.

The cross-layer test suite performs a real local mutual-TLS handshake between test client/server processes; validates an ephemeral X.509-SVID through the official SPIFFE Go SDK; validates a signed RS256 JWT-SVID through the official SDK; verifies the linked three-hop delegation chain; and compares the cross-layer result to `interop/vectors/cross-layer-binding-v1.json`. The same shared vector is checked by the Python reference test `tests/test_cross_layer_interop_vectors.py`. Negative controls reject JWT subject mismatch, bad audience/signature/expiry, untrusted X.509 CA, missing/unverified transport identity, bad relay policy, terminal principal mismatch, chain tampering, wrong root issuer, and action/resource escalation.

Two parser fuzz targets are included and run in CI with bounded smoke campaigns:

```bash
go test -run='^$' -fuzz=FuzzJSONDuplicateDetector -fuzztime=10s -parallel=2
go test -run='^$' -fuzz=FuzzRequestParserNeverPanics -fuzztime=10s -parallel=2
```

## Current local evidence

On 2026-12-02 in the isolated ParallelSandbox Linux development environment (Go `go1.25.14 linux/amd64`):

- `go mod verify`: passed.
- `go test -count=1 -race -cover ./...`: passed; package statement coverage reported 81.9% after adding signed event, cascade graph and event-probe fuzz coverage.
- `go vet ./...`: passed.
- CLI valid three-hop example: accepted and returned `node-0`, `node-1`, `node-2`.
- JSON duplicate-member fuzz smoke: passed; latest run executed 27,621 inputs.
- Request-parser fuzz smoke: passed; latest run executed 24,130 inputs.
- Revocation-event probe fuzz smoke: passed; latest five-second run executed 1,609 inputs without a panic.
- Delegation shared vectors: 25/25 passed (16 delegation and 9 attenuation).
- Cross-layer shared vector: Python and Go agree on terminal principals, 3 delegation IDs, chain digest `0718fef707843181a415108b6a391ead88283afea1b0115e626bb56f879e1aea`, and binding digest `49c9c240f52a4c43ee2aead5703c340bdf30cb78b89356e58d5056194068e09d`.
- Cross-layer positive and negative integration tests: 21 named Go tests, including a real local mTLS handshake.
- Live SPIRE Workload API run: passed with separate UID-2201 server and UID-2202 client; both Go processes obtained identities/bundles over the actual agent socket; JWT-SVID audience `adae-gateway` verified at the server; terminal principal `agent:c`; HTTP 200; forged identity headers ignored.
- Independent revocation freshness profile: **35/35** published Apache-licensed probes passed (22 signed Ed25519 acknowledgement JWS and 13 durable-watermark freshness cases). The Go code verifies the exact tenant/consumer/event digest/epoch and acknowledgement freshness, plus complete/current consumer epochs and timestamp/head integrity. Run `go test -run '^TestPublishedRevocationFreshnessConformance$' -count=1 -v ./...` from `interop/go`.
- Independent scoped revocation-request profile: **22/22** shared Python/Go vectors passed. The Go verifier independently checks tenant authority key + registered subject, delegated signer hop, chain digest and subtree target containment; the durable PostgreSQL append repeats the tenant key/subject/thumbprint check and enforces tenant-scoped JTI uniqueness. CLI smoke: tenant request accepted, ancestor target rejected, tenant issuer spoof rejected.
- Independent signed revocation-event profile: **33/33** Apache-licensed cases passed in both the Python reference adapter and Go verifier. Coverage includes Ed25519 signature/authority, exact tenant/subject/reason/effective binding, expiration/skew, duplicate JSON names, private JWK rejection and compatibility controls. Run `go test -run '^TestPublishedRevocationEventConformance$' -count=1 -v ./...` from `interop/go`.
- Independent local cascade graph tests: root delegation revokes descendants; child and key-dependency revocations preserve ancestors/siblings; malformed/cyclic graphs, missing parents, unknown dependencies, cross-tenant events, duplicate JTIs, unverified events and post-verification claim mutation are rejected. This is local evaluation only, not distributed delivery.
- Commit-bound signed-event/cascade evidence, including the 495/17 Python result, 81.9% Go coverage, all fuzz counts and CLI accept/reject smoke tests, is recorded at [`go-revocation-event-cascade-v1.json`](benchmark-evidence/2026-12-02/go-revocation-event-cascade-v1.json).
- Revocation CLI smoke: valid signed acknowledgement `accept`; fresh watermark snapshot `accept`; tampered Ed25519 signature `reject`. See [`go-revocation-freshness-v1.json`](benchmark-evidence/2026-12-02/go-revocation-freshness-v1.json) for the command and scope record.
- Signed-event CLI smoke: valid authority-signed `ada-revocation/1` event `accept`; tampered-signature event `reject`. The returned `SignedJWSHash` is explicitly distinct from the host-supplied durable ledger `event_digest`; see [the signed event profile](revocation-event-conformance-v1.md).

The full self-hosted evaluator was rerun on the scoped-revocation-request commit. Its machine-readable summary at [`security-engineer-evaluation-0.23.json`](benchmark-evidence/2026-12-02/security-engineer-evaluation-0.23.json) is bound to commit `783bd60bc31b4c1cdbee02906d527175e343e5a9aa1485ccfc0531639cb48a05` and reports **8/8 stages passed** on disposable PostgreSQL 17.12: **529 passed, 13 skipped, 2 warnings** in the Python/PostgreSQL/reference suite; **97/97** fresh-schema integration tests; **58/58** open 0.21 protocol vectors; **16/16** database-backed red-team attacks blocked; and **474/474** executions across six conformance profiles over three repetitions. The scoped revocation-request profile contributed **66/66** executions. The request/Go/DB/live-SPIRE details are recorded in [`scoped-revocation-request-0.23.json`](benchmark-evidence/2026-12-02/scoped-revocation-request-0.23.json). This evaluator does not run customer services or cloud credentials and is not a security certification.

These are local engineering test results, not an independent third-party review. CI will rerun the deterministic tests, static analysis and bounded fuzz smoke on the published branch.

## Live SPIRE Workload API interoperability

The disposable live SPIRE script now exercises the Go cross-layer verifier using the actual official Workload API Unix socket, not in-process test bundles. Reproduce the run with:

```bash
scripts/run_live_spire_independent_workloads.sh
```

The script verifies the checksum-pinned SPIRE 1.16.0 archive, starts a temporary SPIRE server and agent, registers distinct server/client workloads, and issues a JWT-SVID for the client. The Go server runs as UID 2201 (`spiffe://example.org/ns/production/sa/adae-inbound-server`) and the Go client as UID 2202 (`spiffe://example.org/ns/production/sa/adae-outbound-client`). Both obtain X.509/JWT bundle sources through `go-spiffe` v2.9.0. The server requires and verifies the client certificate chain in the TLS handshake, then checks the request's JWT-SVID against the live JWT bundle and verifies that its subject equals the TLS peer SPIFFE ID. It verifies the signed three-hop ADAE delegation chain and the terminal application principal. The client also verifies the server's DNS SAN and expected SPIFFE ID.

The client deliberately sends forged `X-SPIFFE-ID` and `X-ADAE-Principal` headers. They are ignored: the transport identity is read from the server's `Request.TLS` state and the lab's application principal is supplied by the trusted server-side fixture. The request returned HTTP 200 and a cross-layer binding digest; the server reported the client as the expected UID-2202 SPIFFE identity. This demonstrates actual Workload API interoperability for the X.509/JWT/delegation binding path.

Machine-readable results are committed at [`live-spire-go-cross-layer-v1.json`](benchmark-evidence/2026-12-02/live-spire-go-cross-layer-v1.json). The successful run was generated on 2026-12-02 using SPIRE 1.16.0; the official release archive SHA-256 was verified before execution. The temporary server, agent, sockets, credentials and data directory were removed after the run. No customer or hosted services were used.

A second full live run, committed at [`live-spire-go-ca-rotation-v1.json`](benchmark-evidence/2026-12-02/live-spire-go-ca-rotation-v1.json), now exercises the SPIRE **upstream CA rollover and trust-root pruning** lifecycle itself. The test snapshots real old server/client SVIDs, replaces the disposable disk upstream CA, prepares and activates a new local signing authority, taints then revokes the old upstream authority, confirms the SPIRE bundle transitions from two roots to one, and reboots/re-attests the agent using the new-only bundle. The focused [CA rotation evidence](benchmark-evidence/2026-12-02/live-spire-ca-rotation-v1.json) records three real TLS probes after pruning: the old client credential is rejected before the application receives HTTP, a newly issued client credential succeeds with HTTP 200 and the expected SPIFFE ID, and a client trusting only the new root rejects the old server credential during certificate verification. The separately written Go cross-layer Workload API request also succeeds again after rotation. The runner waits for the new workload SVIDs to be published before starting the fresh mTLS check and removes the temporary lab on the normal path.

**Boundaries:** the lab supplies a fixed trusted application principal (`agent:c`) to stand in for the production OAuth authentication middleware; it does not implement an OAuth exchange. The Workload API returned zero CRLs. The live CA rollover validates trust-root rotation and rejection of credentials chained to the pruned root; it does not prove SPIRE-published CRL/leaf revocation, ADAE cascading-revocation state, an external SPIRE trust domain, or customer deployment. These remain separate gates, not implied by the passing identity-binding result.

## Explicit non-goals and relying-party obligations

This Go package is not a production authorization gateway and does not make an action safe to execute by itself. It does not establish the TLS connection or authenticate the application principal; those are trusted host inputs. It consumes SPIFFE bundle sources but does not create or manage a live Workload API connection itself. The package-level cross-layer tests use in-process test bundle sources; the separate live lab documented above verifies the Workload API path against disposable SPIRE 1.16.0. Neither test proves interoperability with a customer trust domain or a production host. The deterministic `DelegationNow` override is reserved for the fixed signed-chain fixture in this lab; production adapters must leave it unset so chain and SVID checks use the same current time. It does not implement WIMSE Workload Proof Tokens or query ADAE's live cascading-revocation ledger. It now independently verifies the scoped `adae-revocation-request/1` profile (22/22 shared vectors), the local signed `ada-revocation/1` event profile (33/33) and a host-supplied local cascade graph, as well as the acknowledgement/freshness profile (35/35). The request verifier does not itself perform the durable append transaction or atomically consume the request JTI; the PostgreSQL service function and unique tenant/JTI constraint enforce that boundary. The Go verifier still does not implement durable epoch-chain verification, event persistence/atomic JTI consumption or distributed delivery; it does not deliver revocations, prove a consumer applied a revoked subject, atomically consume an acknowledgement nonce/JTI, reconcile epochs across multiple live consumers, or linearize a freshness read with a downstream action. It does not enforce distributed call/spend budgets, verify execution receipts, inspect transparency checkpoints/witness quorum, or verify cross-organization responsibility statements.

The relying party must source the TLS state from the genuine server-side accepted connection; authenticate the application principal independently; provision trusted root keys and relay policy from host-controlled configuration; manage fresh X.509/JWT bundle sources; and keep the full ADAE server acceptance/execution path with its live revocation, replay, budget, receipt and evidence checks. This is an experimental independent implementation, not a full independent ADAE service, third-party review or security certification.

## Standards relationship

The module verifies ADAE's own `adae-delegation/1` profile. It is not a WIMSE implementation and does not claim conformance to an IETF Working Group document. The current WIMSE and adjacent individual Internet-Draft landscape, and ADAE's intentionally limited relationship to it, are mapped in [standards alignment](standards-alignment.md).
