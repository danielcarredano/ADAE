# Independent Go delegation and cross-layer verifier — interoperability milestone 0.23

**Status:** experimental reference implementation. **Profiles:** `adae-delegation/1` and `adae-cross-layer-binding/1`. **Target language:** Go 1.25; SPIFFE SDK `github.com/spiffe/go-spiffe/v2` v2.9.0. **Evidence date:** 2026-12-02.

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
- Independent signed revocation-event profile: **33/33** Apache-licensed cases passed in both the Python reference adapter and Go verifier. Coverage includes Ed25519 signature/authority, exact tenant/subject/reason/effective binding, expiration/skew, duplicate JSON names, private JWK rejection and compatibility controls. Run `go test -run '^TestPublishedRevocationEventConformance$' -count=1 -v ./...` from `interop/go`.
- Independent local cascade graph tests: root delegation revokes descendants; child and key-dependency revocations preserve ancestors/siblings; malformed/cyclic graphs, missing parents, unknown dependencies, cross-tenant events, duplicate JTIs, unverified events and post-verification claim mutation are rejected. This is local evaluation only, not distributed delivery.
- Commit-bound signed-event/cascade evidence, including the 495/17 Python result, 81.9% Go coverage, all fuzz counts and CLI accept/reject smoke tests, is recorded at [`go-revocation-event-cascade-v1.json`](benchmark-evidence/2026-12-02/go-revocation-event-cascade-v1.json).
- Revocation CLI smoke: valid signed acknowledgement `accept`; fresh watermark snapshot `accept`; tampered Ed25519 signature `reject`. See [`go-revocation-freshness-v1.json`](../benchmark-evidence/2026-12-02/go-revocation-freshness-v1.json) for the command and scope record.
- Signed-event CLI smoke: valid authority-signed `ada-revocation/1` event `accept`; tampered-signature event `reject`. The returned `SignedJWSHash` is explicitly distinct from the host-supplied durable ledger `event_digest`; see [the signed event profile](revocation-event-conformance-v1.md).

The full self-hosted evaluator was also rerun aft