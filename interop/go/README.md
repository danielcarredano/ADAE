# Independent Go verifier (experimental 0.23 interoperability target)

This is a separate Go implementation of the ADAE `adae-delegation/1` chain verifier. It does not call or wrap the Python reference verifier. It uses Go's standard Ed25519 implementation and the pinned Go JCS implementation from `github.com/cyberphone/json-canonicalization` for RFC 8785 serialization.

## Run

From this directory:

```bash
go test ./...
go run ./cmd/adae-verify -input request.json
# or
cat request.json | go run ./cmd/adae-verify
```

The CLI enforces an 8 MiB request limit and the parser limits JSON nesting to 64 levels. The request JSON contains `chain`, `expected_root_issuer`, `audience`, `action`, `resource`, `trusted_root_keys`, and a deterministic `now` Unix timestamp. It must not contain an expected verdict. The command emits a JSON verdict and exits 0 for valid, 2 for a rejected chain, or 1 for malformed command input/I/O.

The test suite runs the Go verifier against all 16 published delegation vectors and all 9 attenuation vectors, plus parser, JCS, encoding and tamper regressions.

## Scope boundary

This verifier currently covers signed envelope parsing, strict member sets, duplicate JSON member rejection, Ed25519 signatures, exact parent commitments, principal continuity, validity, action/audience/resource matching and monotonic attenuation. It does **not** make an action safe to execute: it does not authenticate the network peer, bind SPIFFE transport identity to the application delegatee, check live cascading revocation, consume replay identifiers, enforce atomic call/spend budgets, verify receipts/transparency witnesses, or interpret responsibility/liability statements. A relying party must keep the full ADAE server acceptance/execution path and its independent state checks.

This is an experimental interoperability implementation, not yet a second implementation of the full dual-layer ADAE system and not a security certification. The Go package and the Python implementation must continue to be tested independently; a shared vector pass is necessary evidence, not proof of equivalence for untested inputs.
