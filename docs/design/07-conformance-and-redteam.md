# Item 7 — conformance suite and red-team harness

Status: implemented in 0.18.0 (top-level `conformance/` package, CLIs
`adae-conformance` and `adae-redteam`, workflow `.github/workflows/conformance.yml`).

## Conformance vectors

`conformance/vectors/*.json` are generated deterministically
(`adae-conformance generate`) from fixed Ed25519 seeds and a fixed clock
(`now = 1800000000`); `adae-conformance check-vectors` fails CI if the
committed files drift from the generator. Each vector is self-contained
(inputs, trusted keys, expected `valid` and an informative `reason_class`).

| suite | positive | negative examples |
|---|---|---|
| delegation | three-hop chain | bad signature, payload tamper, expired / not-yet-valid hop, kid confusion, wrong signer, non-OKP key, extra JWK members, splice, hop gap, self-delegation, unknown field, >2^53 integer, untrusted root, undelegated audience |
| attenuation | narrowing chain | action/resource/audience widening, call/spend/hop ceiling inflation, validity extension, currency change |
| revocation | subtree delegation/key, tenant workload | ancestor, workload by delegate, impersonated revoker, cross-tenant, `alg: none` |
| binding | delegatee PoP | intermediate key with swapped kid, other action, expired, certificate mismatch, cross-tenant |
| receipts | EdDSA receipt | unsigned, `alg: none`, kid confusion, payload tamper |
| checkpoints | quorum checkpoint, inclusion, consistency | below quorum, operator-only cosignature, tampered size, wrong origin, wrong index, split view |
| liability (legacy suite name; cross-org responsibility) | dual-signed statement | missing signature, same org twice, other hop, unregistered terms |

## Runner and adapters

`adae-conformance run --target local|http [--url URL] --report report.json`
evaluates every vector through an adapter and emits
`adae-conformance-report/1` JSON (totals, per-suite counts, per-vector
results). `HttpAdapter` POSTs each vector to `<url>/conformance/<suite>` and
expects `{"valid": bool, "reason": str}`, so other implementations can run the
same suite; `serve_local_adapter()` is the reference server. A permissive
implementation (accepts everything) fails every negative vector (tested).

## Red-team harness

`adae-redteam --bootstrap --database-url postgresql://…/postgres --report r.json`
creates a fresh Supabase-layout database from the migrations, runs a control
(legitimate request on the ledger, MCP and HTTP paths — must succeed), then 16
scripted attacks, each in a fresh tenant:

replay, nonce/PoP reuse, scope widening at hop N, ceiling inflation (direct RPC
by a service_role caller and via Python), expired hop, revoked parent, revoked
identity mid keep-alive (real uvicorn socket), `alg: none`, kid confusion, SVID
audience swap, cross-tenant, 8-worker race/double-spend, log fork/split view
against a witness, witness collusion below quorum, unsigned receipt (Python and
direct RPC), cross-org statement missing one signature.

The report is `adae-redteam-report/1` JSON; the CLI exits non-zero if the
control fails or any attack is not blocked. Running it found one real defect
(`authorize_action` let `ReplayDetected` escape as an exception instead of a
denial decision), fixed in this release.

## CI

`conformance.yml` (actions pinned by commit SHA, `permissions: contents:
read`, `persist-credentials: false`, 30-minute timeout) runs ruff, compileall,
the full pytest suite with coverage on the Supabase layout, vector
reproducibility, the conformance run and the red-team harness against
`postgres:17`.
