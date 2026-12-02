# Independent Go delegation verifier — interoperability milestone 0.23

**Status:** experimental reference implementation. **Profile:** `adae-delegation/1`. **Target language:** Go 1.25. **Evidence date:** 2026-12-02.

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
- I-JSON safe integer bounds and strict integer syntax.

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

The test suite uses all 16 entries in `conformance/vectors/delegation.json` and all 9 entries in `conformance/vectors/attenuation.json`. Additional tests cover duplicate JSON members, trailing JSON, JCS canonicalization, unpaired surrogate rejection, signature tampering, padded base64url, decimal and null integer values, and rejection of caller-supplied expected verdicts.

Two parser fuzz targets are included and run in CI with bounded smoke campaigns:

```bash
go test -run='^$' -fuzz=FuzzJSONDuplicateDetector -fuzztime=10s -parallel=2
go test -run='^$' -fuzz=FuzzRequestParserNeverPanics -fuzztime=10s -parallel=2
```

## Current local evidence

On 2026-12-02 in the isolated ParallelSandbox Linux development environment (Go `go1.25.14 linux/amd64`):

- `go mod verify`: passed.
- `go test -count=1 -race -cover ./...`: passed; package statement coverage reported 79.8%.
- `go vet ./...`: passed.
- CLI valid three-hop example: accepted and returned `node-0`, `node-1`, `node-2`.
- JSON duplicate-member fuzz smoke: passed; the latest recorded run executed 2,556 inputs.
- Request-parser fuzz smoke: passed; the latest recorded run executed 24,677 inputs.
- Shared vectors: 25/25 passed (16 delegation and 9 attenuation).

These are local engineering test results, not an independent third-party review. CI will rerun the deterministic tests, static analysis and bounded fuzz smoke on the published branch.

## Explicit non-goals and relying-party obligations

This verifier does **not** establish who presented the chain. It does not authenticate a TLS/mTLS peer, obtain or verify an X.509-SVID or JWT-SVID, implement WIMSE Workload Proof Tokens, bind transport identity to the application delegatee, consult the live revocation ledger, check distributed revocation freshness, consume a nonce/JTI, atomically enforce shared call/spend budgets, verify execution receipts, inspect transparency checkpoints/witness quorum, or verify cross-organization responsibility statements.

The profile itself requires relying parties to combine chain verification with caller/holder binding, fresh authenticated revocation checks, replay prevention, atomic budget enforcement, live policy and durable evidence. ADAE's server-side transaction/execution path remains responsible for those controls. This Go module is an independent verifier for one profile layer—not an alternate production authorization gateway, a full independent ADAE implementation, or a security certification.

## Standards relationship

The module verifies ADAE's own `adae-delegation/1` profile. It is not a WIMSE implementation and does not claim conformance to an IETF Working Group document. The current WIMSE and adjacent individual Internet-Draft landscape, and ADAE's intentionally limited relationship to it, are mapped in [standards alignment](standards-alignment.md).
