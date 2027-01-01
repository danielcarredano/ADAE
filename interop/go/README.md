# Separately written Go verifier (experimental 0.23 interoperability target)

This is a separate Go implementation of ADAE's `adae-delegation/1` signed-chain, `adae-cross-layer-binding/1` identity-binding, `ada-revocation/1` signed-event verification/local cascade evaluation, `adae-revocation-ack/1` acknowledgement/freshness verification, `adae-revocation-request/1` scoped revoker authorization, and `adae.revocation-epoch-chain.v1` durable epoch/event chain verification profiles. It does not call or wrap the Python reference verifier. It uses Go's standard Ed25519 implementation, the pinned Go JCS implementation from `github.com/cyberphone/json-canonicalization` for RFC 8785 serialization, and the official `github.com/spiffe/go-spiffe/v2` SDK for X.509-SVID and JWT-SVID validation. Use Go 1.26.12 or a newer patched toolchain. See [go.mod](go.mod) for the current SPIFFE SDK pin and [the security policy](../../SECURITY.md) for older checkouts.

## Run

From this directory:

```bash
go test ./...
go run ./cmd/adae-verify -input request.json
# verify one expectation-free revocation probe
cat revocation-probe.json | go run ./cmd/adae-verify --profile revocation-freshness
cat revocation-event-probe.json | go run ./cmd/adae-verify --profile revocation-event
cat revocation-request-probe.json | go run ./cmd/adae-verify --profile revocation-request
cat epoch-chain-snapshot.json | go run ./cmd/adae-verify --profile revocation-epoch-chain
# or
cat request.json | go run ./cmd/adae-verify
```

The CLI enforces an 8 MiB request limit and the parser limits JSON nesting to 64 levels. With the default `delegation` profile, the request JSON contains `chain`, `expected_root_issuer`, `audience`, `action`, `resource`, `trusted_root_keys`, and a deterministic `now` Unix timestamp. With `--profile revocation-freshness`, it accepts one expectation-free probe using protocol `adae-conformance/revocation-freshness/1`; with `--profile revocation-event`, it accepts one signed-event probe using `adae-conformance/revocation-event/1`; with `--profile revocation-request`, it accepts one scoped authorization request with a tenant authority subject map and complete scope-chain context; with `--profile revocation-epoch-chain`, it verifies an ordered one-snapshot export of the tenant epoch and event rows. It emits a JSON result and exits 0 for accept, 2 for reject, or 1 for malformed/unsupported input or I/O.

The test suite runs the Go verifier against all 16 published delegation vectors and all 9 attenuation vectors, all **38 published revocation-freshness probes** (22 Ed25519 acknowledgement JWS and 16 database-derived watermark cases), and all **33 signed revocation-event probes** and all **22 shared scoped revocation-request probes**, plus parser, JCS, encoding and tamper regressions. Separate graph tests cover cascade depth, root/child delegation and key-dependency branch behavior, graph cycles and malformed references, tenant separation, duplicate JTI and post-verification event mutation. The live cross-layer tests create an ephemeral CA and SPIFFE X.509-SVID, perform an actual local mutual-TLS handshake, validate an RS256 JWT-SVID through the SPIFFE SDK, verify the three-hop delegation chain, and compare the resulting evidence digest with the shared Python/Go vector at `interop/vectors/cross-layer-binding-v1.json`. Negative tests exercise peer/SVID mismatch, bad SVID audience/signature/expiry, untrusted X.509 authority, invalid relay policy, terminal principal mismatch, action/resource escalation and missing TLS verification evidence.

## Durable revocation epoch-chain verifier

The Go implementation verifies the durable `ada_revocation_epochs` and `ada_revocation_events` snapshot: contiguous epochs from one, null genesis link, previous-event digest equality, unique lowercase SHA-256 event digests, exact event-row parity, ordered rows and tenant isolation. It emits the current epoch, head digest, event count and a JCS-derived chain digest. The shared 16-case corpus is `testdata/revocation_epoch_chain_v1.json`; accepted cases compare the complete Go result with the Python reference chain digest.

```bash
go test -run '^TestPublishedRevocationEpochChainConformance$' -count=1 -v ./...
go run ./cmd/adae-verify --profile revocation-epoch-chain -input epoch-chain-snapshot.json
```

The strict input is `{tenant_id, epochs, events}`. Use `PostgresLedger.get_revocation_epoch_chain()` to obtain a one-statement MVCC snapshot; `snapshot.as_json()` is the exact CLI input. This verifies the supplied snapshot's internal consistency, not the honesty of its database source, consumer application, or linearizability with a concurrent side effect.

## Scoped revocation-request verifier

The Go implementation independently verifies `adae-revocation-request/1`: exact JCS compact-JWS segments, Ed25519 signer key ID, tenant binding, positive bounded lifetime, JTI length, reason and subject digest, active tenant authority key **and registered subject**, or a complete verified delegation chain with the issuer's exact delegated key and subtree-contained target. Tenant-only subject types are rejected for delegated authority. The shared 22-case input corpus is `testdata/revocation_request_v1.json` and is compared against the Python reference decisions by `TestPublishedRevocationRequestConformance`.

Run a single request probe with the expectation-free JSON input shape:

```bash
go run ./cmd/adae-verify --profile revocation-request -input revocation-request-probe.json
```

The input supplies `compact_jws`, `tenant_id`, `tenant_authority_keys`, `tenant_authority_subjects`, `scope_chain`, `trusted_root_keys`, and verifier-controlled ISO-8601 `now`. It does not supply an expected verdict. The verifier emits `accept`/`reject`; it does not append the revocation event or consume the request JTI. The 2026-12-02 commit-bound Go/Python/PostgreSQL and repeated conformance results are in [`scoped-revocation-request-0.23.json`](../../docs/benchmark-evidence/2026-12-02/scoped-revocation-request-0.23.json). The database append function independently binds tenant authority key ID, JWK thumbprint and issuer subject, and the authorization table's unique `(tenant_id, request_jti)` constraint provides durable replay rejection. Delegated-chain signature verification remains a trusted verifier-service responsibility before the restricted database append call.

## Revocation acknowledgement and freshness verifier

The separately written Go implementation now exposes `VerifyRevocationAckJWS` and `RevocationFreshnessStatus.AssertFresh`, plus `EvaluateRevocationFreshnessProbe` for the open adapter contract. The acknowledgement verifier checks compact JWS serialization, the exact `EdDSA`/`adae-revocation-ack+jws` header profile, a host-supplied public-only Ed25519 consumer JWK, signature, exact tenant/consumer/event digest/epoch binding, JTI shape and the profile's 300-second maximum acknowledgement age / 30-second clock skew. The freshness verifier consumes a status snapshot that the host must have obtained from its trusted durable ledger query; it rejects incomplete history, negative/ahead/lagging epochs, invalid or inconsistent head digests, stale checks beyond five seconds, and future timestamps beyond the configured skew.

The probe adapter accepts one request at a time with protocol `adae-conformance/revocation-freshness/1`; no expected verdict is carried in the request. Run one probe through the CLI:

```bash
go run ./cmd/adae-verify --profile revocation-freshness -input revocation-probe.json
```

It emits `accept`, `reject`, or `error`; exit codes are 0, 2 and 1 respectively. The exact 38-case Apache-licensed source manifest is copied to `testdata/revocation_freshness_v1.json`. `go test -run '^TestPublishedRevocationFreshnessConformance$' -count=1 -v ./...` compares Go with every published expected decision.
The 2026-12-02 passing run, including the exact commit, 79.7% package coverage, 10-second fuzz counts and CLI accept/reject smoke tests, is recorded at `docs/benchmark-evidence/2026-12-02/go-revocation-freshness-v1.json`.

**Security boundary:** the JWS acknowledgement verifier authenticates the signature and binds the exact event/epoch; it does not atomically consume the acknowledgement JTI or persist an acknowledgement. The watermark verifier validates a caller-supplied struct but does not itself query PostgreSQL, poll a consumer, deliver events or prove that a consumer applied the revoked subject before acknowledging. The host must load the expected event, consumer identity, trusted key set and watermark from its trusted durable state, then enforce atomic replay/epoch updates and action-vs-revocation linearization at the database/side-effect boundary. Passing 38 local probes is not evidence of distributed delivery, cascading propagation across processes, exactly-once application, or production leaf-revocation behavior.

## Signed revocation-event verifier and cascade graph

`VerifyRevocationJWS` independently verifies the legacy `ada-revocation/1` compact EdDSA JWS with an authority key selected by the host. The expected tenant, authority subject/key ID, subject type/digest, reason and effective timestamp are explicit context values sourced from trusted registry/ledger state; they are never inferred from the unverified token and then reused as trust. It enforces the event audience/version, key/signature, 30-second issued-at skew, expiration and 600-second maximum lifetime, strict canonical base64url and duplicate-member checks, and the creator's subject-digest/reason syntax. For compatibility with the current reference verifier, unknown non-critical header extensions and additional signed payload claims are accepted but ignored; `crit` and `b64=false` are rejected.

The returned `VerifiedRevocationEvent` exposes `SignedJWSHash`, the SHA-256 digest of the exact compact-JWS bytes. This is deliberately **not** ADAE's durable ledger `event_digest`: the current ledger accepts that separate digest as a host-supplied value, and the database event/epoch chain is not independently derived or verified by this Go function. Its unexported verification seal lets the cascade evaluator reject a caller that modifies exported claims after verification. `ComputeRevocationCascade` then validates a delegation parent graph and a typed dependency index. A delegation revocation marks that node and descendants; a principal/key/other supported dependency revocation marks only its listed dependent nodes and those descendants. Cycles, missing parents, unknown dependent nodes, malformed digests, cross-tenant events, duplicate JTIs, future-effective events and unverified or modified event values fail closed.

Run one event probe:

```bash
go run ./cmd/adae-verify --profile revocation-event -input revocation-event-probe.json
```

The open event profile contains 32 Apache-licensed cases and is copied to `testdata/revocation_event_v1.json`. `go test -run '^TestPublishedRevocationEventConformance$' -count=1 -v ./...` evaluates all published cases. The package also has separate graph tests for root/child delegation, key dependency isolation, cascade depth, malformed/cyclic graphs, cross-tenant events, duplicate JTIs and post-verification mutation.
`FuzzRevocationEventProbeNeverPanics` fuzzes malformed profile requests and signed-event parsing independently; CI runs a bounded two-second smoke campaign.
The 2026-12-02 exact-commit evidence, with profile counts, cascade test coverage, Go race/vet/coverage, three fuzz counts and CLI results, is recorded at `docs/benchmark-evidence/2026-12-02/go-revocation-event-cascade-v1.json`.

**Scope boundary:** this is event signature/claim verification and a deterministic local graph evaluation. It does not authorize a revoker's scope, derive/validate the durable ledger `event_digest`, persist/atomically consume event JTIs, append durable tenant epochs, validate the database previous-digest chain, deliver the event to consumers, prove applied-before-ack, or linearize authorization with a downstream side effect. Those require the scoped `adae-revocation-request/1` verifier, authoritative PostgreSQL transactions, and distributed consumer workers. The Go graph function is not a live cascading-revocation service.

## Cross-layer verifier API

`VerifyCrossLayerBinding` takes a `CrossLayerRequest` assembled by trusted server-side middleware. The `TLSState` must come from the accepted server-side TLS connection (for example, the server's `tls.Conn.ConnectionState()`), with a completed TLS 1.2+ handshake, peer certificates and non-empty `VerifiedChains`. It must never be constructed from HTTP headers, caller-supplied certificate bytes, or a JSON request field. `X509Bundles`, `JWTBundles`, trusted delegation roots and relay policy are host-owned configuration. The request's `ApplicationPrincipal` must be the principal already authenticated by the application's own OAuth/authentication layer—not a value copied from an untrusted token field.

The SPIFFE SDK's Workload API sources are suitable host-owned bundle providers. The following is the intended source lifecycle (error handling and shutdown belong to the hosting application):

```go
ctx, cancel := context.WithCancel(context.Background())
defer cancel()
x509Source, err := workloadapi.NewX509Source(ctx)
if err != nil { return err }
defer x509Source.Close()
jwtSource, err := workloadapi.NewJWTSource(ctx)
if err != nil { return err }
defer jwtSource.Close()

// Pass x509Source and jwtSource as the X509Bundles and JWTBundles fields
// when a trusted handler constructs CrossLayerRequest from its live
// server-side TLS connection state and authenticated principal.
```

The sources block until their initial Workload API update. The hosting application must manage source lifecycle, monitor update/freshness and fail closed when the sources are stale or unavailable. This verifier delegates cryptographic SVID parsing/verification to go-spiffe; it does not itself establish a connection to a SPIRE agent or implement Workload API source refresh.

## Scope boundary

The Go package now independently covers signed delegation parsing, strict JSON, JCS, Ed25519 signatures, parent commitments, attenuation, and the binding between a server-supplied verified mTLS peer SPIFFE ID, a JWT-SVID verified against a trusted JWT bundle, a host-authenticated application principal, a server-owned relay policy and the terminal delegation principal. The cross-layer evidence includes a canonical chain digest and canonical binding digest. A shared vector asserts that Python and Go produce identical results for the tested binding document.

It does **not** make an action safe to execute by itself. It does not query ADAE's live cascading-revocation ledger. It verifies signed revocation events and can compute an in-memory cascade view over a host-supplied graph; it validates a supplied acknowledgement and database-derived freshness snapshot, but does not fetch the snapshot from PostgreSQL, deliver revocation events, prove consumer application of a revoked subject, atomically consume the acknowledgement JTI, or linearize a freshness result with a downstream action. It does not enforce distributed call/spend budgets, verify execution receipts, verify transparency checkpoint consistency/witness quorum, or cryptographically verify cross-organization responsibility statements. It does not execute tools or transactions. A relying party must keep the full ADAE server acceptance/execution path and its independent state checks. The TLS connection state and authenticated application principal are security-sensitive inputs: the hosting adapter must source them from the actual accepted connection and successful authentication context.

The package-level cross-layer unit tests use short-lived local test certificates and in-process SPIFFE bundle sources. The separate repository-level live test described below connects Go server/client workloads to the disposable SPIRE Workload API; it is not a customer trust-domain test, third-party audit, or security certification. This is an experimental interoperability implementation, not yet a second implementation of the full ADAE service. Shared vector results are necessary evidence, not proof of equivalence for untested inputs.


## Live SPIRE Workload API test

The repository-level live lab builds `cmd/adae-spire-cross-layer`, registers distinct UID-backed server and client workloads in a disposable SPIRE server, and runs those Go processes under UID 2201 and UID 2202. The command uses `workloadapi.NewX509Source` and `workloadapi.NewJWTSource` against the real Unix socket; the client fetches a JWT-SVID for `adae-gateway`, and the server validates it against the Workload API JWT bundle while binding its subject to the peer certificate in `http.Request.TLS`. The client independently verifies the server's SPIFFE X.509-SVID.

Run the full disposable lab from the repository root (requires root privileges, `setpriv`, and network access to the checksum-pinned SPIRE release):

```bash
scripts/run_live_spire_independent_workloads.sh
```

The lab uses a fixed trusted application principal fixture (`agent:c`) in place of the production OAuth middleware. It does not connect to a customer SPIRE deployment, and the current SPIRE test returned zero CRLs and did not perform CA rollover or live revocation. The committed success result is `docs/benchmark-evidence/2026-12-02/live-spire-go-cross-layer-v1.json`.

### Cache age compatibility

A timestamp ahead of the verifier by at most the configured skew has effective
age zero. Larger future offsets fail validation. A zero maximum permits no cached
status, including one with effective age zero. Go callers using a zero-valued
`MaxCacheAgeSeconds` must now pass an explicit positive value to enable reuse.
The profile adapter supplies five seconds. This boundary concerns status reads,
not the separate lifetime of a signed acknowledgement.
