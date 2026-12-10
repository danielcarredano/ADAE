# ADAE reference guide

This guide preserves the earlier README’s technical details, API examples and historical evidence. Commands run from the repository root unless a section says otherwise.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:f928da1da8d1ef11e3a35cdc47f770ccf7af7f13cedafc95180b5170fb456352 -->

> **ADAE open-source reference implementation · Apache-2.0.** New integrations use the signed v4 acceptance path and the multi-host revocation schema. See [Verification status](#verification-status) for evidence from the unified release and the boundaries of its tests.

<!-- /coderabbit-ai-generated:v1 -->

This repository contains the Agent Delegation Attestation Engine (ADAE): an open, dual-layer (network + application) multi-hop delegation attestation and cascading-revocation layer with independently verifiable provenance and liability binding. It combines a PostgreSQL-backed acceptance/revocation ledger, MCP authorization gateway, Cloudflare trust coordinator, customer-host runtime, SPIRE JWT/X.509 identity integrations, receipt/transparency evidence, and reference simulators. The administrator dashboard and reference payment/cloud actions are explicitly local demonstrations; production adapters and host identity integration remain deployment responsibilities.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:bfe6b74d3f85dd60aa3db8980f3406f98e69efa3653efc8c2544ef7067b4df20 -->

## Quickstart

Install Git, Make and Docker with Compose. The first run downloads images and Python packages.

```sh
git clone https://github.com/shshhsdans-alt/ADAE.git
cd ADAE
make quickstart
```

Open <http://127.0.0.1:8765> for the in-memory demo. Compose also starts a local PostgreSQL 17 instance and applies the baseline and migrations. The demo simulates actions; it does not use the database for its in-memory ledger or call external payment or cloud services. Press Ctrl-C, then run `make down` to stop the containers and keep the database volume.

<!-- /coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:c8879878cfa3f32c9a6e7bee59b4973542dc24eefd1d0ccc428cc85a488f69e8 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:ec86d9ce5899e02f17a391c8783fe2d859a32d4979ece68f60295ed97f56269b -->

## Verification status

[Delegation depth, clock skew and backend portability](../docs/ledger-state-machine.md): measured 1-, 5- and 10-envelope chains against PostgreSQL 17.12, compared Go and Python verification, and exercised delayed and disconnected admission.

<!-- /coderabbit-ai-generated:v1 -->

The [unified `main` revision 7e1f9047d6cc](https://github.com/shshhsdans-alt/ADAE/commit/7e1f9047d6cc8d74c26bca8c48eff8d459e07bb32b55cc8e0eac352e70ab9fc2) passed [hosted CI](https://github.com/shshhsdans-alt/ADAE/actions/runs/47039419904). See the [proof-pack scorecard](../docs/verification/7e1f9047d6cc/proof-pack.json) and [SPIRE/PostgreSQL measurements](../docs/verification/7e1f9047d6cc/spire-postgres.json) preserved from that run. [Current checks on main](https://github.com/shshhsdans-alt/ADAE/actions?query=branch%3Amain) may cover later revisions. Separately, [GitHub’s managed Dependency Graph submission](https://github.com/shshhsdans-alt/ADAE/actions/runs/47039424357) returned HTTP 500. The PR Dependency Review and CI dependency audit passed.

| Check | Measured result on that revision |
|---|---|
| Signed v4 acceptance, PostgreSQL 17.12 | 6,000 requests in 120.0 s as `service_role`. The 20-unit ceiling admitted 20 and rejected 2,980 excess requests. All 1,500 post-revocation requests were denied. Client FD delta: 0. Acceptance latency p50 / p95 / p99: 14.59 / 19.61 / 26.47 ms. |
| Live SPIRE CA rollover + PostgreSQL on one mTLS connection | 6,000 accepted requests (5,882 during root overlap) using credentials issued to separate workload UIDs. Certificate revocation closed the connection; a fresh request was denied before the handler. Request latency p50 / p95 / p99: 2.53 / 2.97 / 3.25 ms. |
| Offline evidence and parsers | Hash consistency and witness-authenticated verification passed with synthetic witness keys in a network-disabled container. 10,000 generated examples exercised 60,000 parser calls. |

Reproduce the ledger, offline and parser results with `make proof-pack` (Linux containers, Docker, Git, Bash, Make and Python 3). Its scorecards are in `build/proof-pack/`. This run recorded 31 s of setup and 145.2 s of checks. Timings depend on hardware and caches. The live SPIRE test runs separately in the CI job named `test`; see [the local runner](../scripts/run_live_spire_independent_workloads.sh).

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:079ca96443ef509eb92b8e5e3f6f105f1ff68945309a8454fecc715b7985a8e3 -->

**Combined live soak:** The [live SPIRE runner](../scripts/run_live_spire_independent_workloads.sh) now sends signed v4 requests through five existing mTLS connections while the upstream CA rolls over. It checks durable spend exhaustion during root overlap, revokes an ancestor midway through the run, and checks the receipt and per-hop usage totals. The runner reports latency and process FD counts in `ca_rotation.postgres_mtls_traffic`. Fresh-credential handshakes and certificate-triggered connection teardown are checked separately after CA pruning. The earlier measurements above still describe the revision identified in the table.

**Coverage limits:** The combined soak uses a disposable database and a single lab process for both HTTP endpoints. It does not measure SPIRE or PostgreSQL process FD leaks, native SPIRE CRL publication, independently operated witnesses, or external deployments.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:910b722a3f88e1905b17b50463d0a70269ddfb625c5944e13a8be83a425068a9 -->

## Local delegation walkthrough

Run `make delegation-walkthrough` with Docker, Bash, Make, curl and internet access for setup. It runs a disposable SPIRE server and agent, PostgreSQL 17 and a local simulated payment tool. After a signed delegation is accepted over mTLS and the MCP execution tool runs, the example revokes an ancestor and verifies that the next request is denied before the tool runs. It then verifies the signed receipt and witness checkpoint in a network-disabled container.

See [the walkthrough guide](../examples/delegation_walkthrough/README.md) for setup, outputs and security limits. This is a local integration lab with synthetic trust and a simulated side effect; it is not a production MCP deployment or an independent security assessment.

## Local validation entrypoints

<!-- /coderabbit-ai-generated:v1 -->

```bash
# Existing 0.20 distributed-runtime conformance profiles
adae-conformance --profile spiffe-jwt-svid
adae-conformance --profile delegation-chain
adae-conformance --profile cross-layer-binding
adae-conformance --profile revocation-freshness
adae-conformance --profile revocation-event
adae-conformance --profile revocation-request

# 0.21 protocol-vector and red-team suites
adae-conformance-021 check-vectors
adae-conformance-021 run --target local --report conformance-report.json
adae-redteam --bootstrap --report redteam-report.json
```

The 0.20 and 0.21 commands are intentionally separate so the new protocol vectors do not silently replace the existing distributed-runtime conformance profiles.

### Self-hosted security-engineer evaluation

To let an independent engineer reproduce the database-backed tests and adversarial checks on their own machine, run `scripts/evaluate_security_engineers.sh`. It starts a private, disposable PostgreSQL 17.12 container, runs the full Python/PostgreSQL and conformance verification, the migrated-schema integration suite and the red-team harness, writes a hashed machine-readable report under `build/security-engineer-eval/`, and removes the database/container on exit. It requires Docker Compose but no cloud accounts or production credentials. See [the security-engineer evaluation guide](../docs/security-engineer-evaluation.md).

The optional dashboard remains a visual local simulation with an in-memory fixture ledger and synthetic workload identity; it is not the production host or proof of live SPIFFE authentication.

### Independent Go verifier (0.23 interoperability work)

The repository now includes an experimental, separately implemented Go verifier for `adae-delegation/1` signed chains, `adae-cross-layer-binding/1` SPIFFE-to-application binding, `adae-revocation-request/1` scoped revoker authorization, `adae.revocation-epoch-chain.v1` durable epoch/event history verification, `ada-revocation/1` signed events and a local cascading-impact graph, plus `adae-revocation-ack/1` consumer acknowledgement/freshness checks. The signed-event and graph test record is [preserved here](../docs/benchmark-evidence/2026-12-02/go-revocation-event-cascade-v1.json); the scoped-request and epoch-chain verifier results are in the [local evidence pack](../docs/benchmark-evidence/2026-12-02/README.md). It uses Go Ed25519, the official SPIFFE Go SDK for X.509-SVID/JWT-SVID verification, and a pinned RFC 8785 JCS implementation; it does not call the Python verifier. The cross-layer tests create a real local mTLS handshake, verify JWT-SVID and X.509-SVID credentials, and compare a shared binding digest with Python. Run the package independently:

```bash
cd interop/go
go test -count=1 ./...
go vet ./...
go run ./cmd/adae-verify -input testdata/three-hop-valid-request.json
go run ./cmd/adae-verify --profile revocation-freshness -input revocation-probe.json
go run ./cmd/adae-verify --profile revocation-event -input revocation-event-probe.json
go test -run '^TestPublishedRevocationRequestConformance$' -count=1 -v ./...
go run ./cmd/adae-verify --profile revocation-request -input revocation-request-probe.json
go test -run '^TestPublishedRevocationEpochChainConformance$' -count=1 -v ./...
go run ./cmd/adae-verify --profile revocation-epoch-chain -input epoch-chain-snapshot.json
```

The Go suite checks all 16 published delegation and 9 attenuation vectors, 35 published revocation-freshness probes (22 Ed25519 acknowledgement JWS cases and 13 database-watermark freshness cases), 22 shared scoped revocation-request cases, and 16 shared durable epoch-chain cases (including Python/Go chain-digest parity), along with parser, signature, canonicalization and tamper regressions. It now also checks all 33 signed revocation-event vectors, and graph tests cover root/child/key dependency cascades, cycle/tenant/JTI rejection and mutation of verified claims. The local 2026-12-02 Go run passed all 35 revocation probes and standalone CLI smoke tests for a valid signed acknowledgement, a fresh consumer watermark and a tampered-signature rejection; see [`go-revocation-freshness-v1.json`](../docs/benchmark-evidence/2026-12-02/go-revocation-freshness-v1.json). Run an individual revocation probe using `go run ./cmd/adae-verify --profile revocation-freshness -input revocation-probe.json`. The event verifier binds `ada-revocation/1` JWS to a host-selected authority key, tenant, target, reason and effective time; `ComputeRevocationCascade` evaluates a local delegation parent/dependency graph. The request verifier checks tenant-authority subject/key binding, delegated-hop key binding and subtree target containment; it does not append the request or consume its JTI. The matching PostgreSQL subject-binding migration is staged as pending source and validated in the disposable evaluator; it has not been applied to the hosted Supabase project. The restricted PostgreSQL append transaction persists the event and authorization atomically and enforces tenant-scoped JTI uniqueness. Neither the Go request verifier nor the local cascade graph delivers revocations to consumers, proves application by every consumer, consumes consumer acknowledgements, or establishes cross-process propagation. A shared vector verifies that Go and Python produce identical cross-layer binding digests. The disposable live SPIRE script additionally runs the Go verifier against the actual Workload API socket with separate UID-attested server/client workloads, fetches the client's JWT-SVID, verifies peer identity on the live TLS server connection, and rejects reliance on caller-supplied identity headers. See the recorded [live Go/SPIRE evidence](../docs/benchmark-evidence/2026-12-02/live-spire-go-cross-layer-v1.json). This is still an experimental interoperability slice: the host must supply genuine TLS connection state, authenticated application principal, trusted roots and fresh SPIFFE bundle sources. The live harness uses a fixed trusted application-principal fixture rather than OAuth. It does not yet independently implement live cascading revocation, atomic replay/budget state, receipts, transparency witnesses or responsibility statements. See [the Go verifier guide](../interop/go/README.md) and [the 0.23 interoperability record](../docs/independent-implementation-go-v1.md).

## Open protocol, specification and governance

ADAE is released under the [Apache License 2.0](../LICENSE), with project notices in [NOTICE](../NOTICE). The complete 0.21 composition is documented in the [ADAE 0.21 dual-layer attestation and cascading-revocation profile](../docs/protocol-profile-adae-021-v1.md). The application delegation envelope remains separately specified as [`adae-delegation/1`](../docs/protocol-profile-adae-delegation-v1.md).

The implementation status and residual risks are in the [threat model](../docs/threat-model.md); the [standards alignment](../docs/standards-alignment.md) describes alignment, not certification. Review the [security policy](../SECURITY.md), [contribution guide](../CONTRIBUTING.md), and [code of conduct](../CODE_OF_CONDUCT.md) before contributing or reporting a vulnerability.

Independent implementers can run the [0.21 conformance corpus](../conformance/PROFILE.md). Its per-file hashes, suite counts and vector IDs are recorded in [`conformance/manifest.json`](../conformance/manifest.json) and checked by `python tools/check_021_conformance_manifest.py`. The Python package is the reference implementation and SDK; the HTTP adapter contract permits other languages to test against the same vectors.


## Transaction model

ADAE 0.21 uses one server-validated action-acceptance path: `PostgresLedger.accept_request()` calls `public.ada_accept_action_v4(jsonb)`. The caller supplies signed delegation envelopes, a one-time proof identifier, and the last revocation epoch it observed; it does **not** supply trusted digest/ceiling records or a list of “already checked” revoked digests. PostgreSQL and the verifier derive the hop digests, root-key bindings, attenuation limits, action scope, tenant, and time bounds from the signed chain and registered policy.

The v4 SQL function is the atomic commit boundary. It shares the tenant lock with revocation updates, checks the observed/current revocation epoch and required executor acknowledgements, checks scoped revocation subjects, consumes the tenant-scoped one-time nonce, enforces replay protection, writes the accepted action and immutable receipt/evidence/liability associations, and persists the signed receipt/transparency references. The database, not process-local Python state, arbitrates concurrent requests. Any error rolls back that acceptance transaction. The legacy v3 acceptance RPC remains present for upgrade-history compatibility, but its `service_role` EXECUTE privilege is revoked; the runtime readiness gate fails if the v4 grant is missing or v3 is still executable.

At execution time, the existing 0.20 execution-claim RPC rechecks receipt context, principal, executor, delegation revocation, and exact acknowledgement of current revocation history before the customer tool adapter can proceed. Acceptance and execution are separate authorization boundaries: a previously accepted action is not an unconditional right to execute after revocation.

## Security boundary

The 0.20 network identity layer remains intact: configured OIDC issuer/audience verification, SPIFFE JWT-SVID verification, trusted TLS peer X.509-SVID verification, and the existing cross-layer host/relay policy checks continue to run. In 0.21 the application request adds a terminal-delegatee proof-of-possession bound to the exact tenant, action, resource, audience, and signed delegation-chain digests. When the access token carries `cnf.x5t#S256`, that thumbprint must match the verified transport certificate; the certificate identity is taken only from trusted server TLS state, never from caller-supplied identity headers. The MCP request also carries the caller-observed revocation epoch; missing, malformed, stale, or future claims fail closed.

The production host requires an injected durable Ed25519 receipt signer with a stable key ID. It does not generate an ephemeral production receipt key. The `aws-kms` extra supplies `KmsEd25519Signer`; a customer-managed signing service can provide the same interface. The optional connection-level revocation guard is disabled by default to preserve existing 0.20 host deployments; enabling it requires mTLS and a registered SPIFFE trust-domain-to-tenant mapping, then checks revocation on every HTTP request and closes a connection when the target ASGI server exposes the `adae.close_connection` extension. Server-specific in-flight HTTP/2 stream termination must be validated against the actual deployment.

The service-role database credential is backend-only and must never be shipped to a client. API roles receive no direct write access to tenant ledgers, receipt, witness, or liability tables. New SECURITY DEFINER functions pin `search_path` to `pg_catalog, pg_temp` and are granted only to intended runtime roles. The 0.21 SQL schema was checked on PostgreSQL 17 with the Supabase `extensions` layout; no production database was modified during this milestone.

## HTTP request signatures (RFC 9421)

The HTTP evidence adapter uses the RFC 9421 implementation pinned at http-message-signatures 3.0.0. It signs the request method, authority, target URI, Content-Type, and Content-Digest. The body digest is generated and verified against the exact encoded body bytes. Signing can be delegated to the existing Ed25519 KMS provider using the library's prepare/apply interface, so the private key stays in KMS.

Each signature carries a short-lived created/expires window, application tag, immutable key ID, and per-request nonce. The verifier returns the verified nonce but does not mark it consumed. The preferred PostgresLedger entrypoint verifies the workload's JWT-SVID against a tenant-authenticated SPIFFE bundle, resolves active executor signing keys whose trust-anchor subject equals that SPIFFE ID and key type is executor, verifies the HTTP signature, compares the JCS body to the exact action/delegation bundle, and passes the HTTP nonce into the transactional action-ledger acceptance function. This binds the signing key to the workload identity and makes signature replay and action acceptance one database transaction. TLS is still required; signatures provide integrity/authenticity, not confidentiality.

~~~python
from ada_ledger import sign_http_message, verify_jwt_svid

# Agent side: sign the exact bytes that will be transmitted.
sign_http_message(prepared_request, body=body, signer=executor_kms_signer,
                  nonce=one_time_nonce, created=created_at, expires=expires_at)

# API side: verify the SVID with the tenant's authenticated SPIFFE bundle.
verified_svid = verify_jwt_svid(
    svid_token, trust_domain=trust_domain, bundle=trusted_bundle,
    audience="adae-action-api",
)
await ledger.verify_and_consume_http_bundle(
    message=prepared_request,
    body=body,
    transport=verified_transport_identity,
    verified_svid=verified_svid,
    access_token_claims=verified_access_token_claims,
)
~~~

## Delegator-bound multi-hop delegation

The first application-layer delegation profile is specified in `docs/protocol-profile-adae-delegation-v1.md`, with a JSON Schema at `schemas/delegation-envelope-v1.schema.json`. The `ada_ledger.delegation` module provides a reference Ed25519 verifier and signing helper for the `adae-delegation/1` envelope.

Each child is signed by the exact public key delegated to it by its parent. The child binds the complete signed parent envelope by digest and must attenuate audience, actions, resources, validity, hop depth, call ceiling, spend ceiling, and currency. The verifier requires an out-of-band root key and expected root principal, and checks the requested audience, action, and resource at every hop.

```python
from ada_ledger import verify_delegation_chain

verified_ids = verify_delegation_chain(
    chain,
    trusted_root_keys={"root-kid": root_public_jwk},
    expected_root_issuer="org:example",
    expected_audience="payments-api",
    required_action="payment:read",
    required_resource="account:123",
)
```

This verifier establishes cryptographic continuity and static attenuation only. The request path must still authenticate network peers, bind the transport identity to the application principal, enforce live revocation state and replay protection, atomically consume budgets, and require terminal executor receipts. Do not treat successful chain verification alone as permission to execute an action.

## Cascading revocation

Signed revocation objects support the ADAE registry's subject types while preserving the existing `trust_anchor_key` default for backward compatibility. The `ada_ledger.revocation_graph` module evaluates already-verified revocation payloads against a delegation-parent graph and a key/workload dependency index. A revoked parent invalidates descendants; a revoked child does not invalidate its parent or unrelated siblings.

```python
from ada_ledger import compute_revocation_cascade

effective = compute_revocation_cascade(
    delegation_parents=parent_digest_by_child,
    dependency_index=dependent_delegations_by_identity_digest,
    verified_revocations=verified_revocation_payloads,
    tenant_id=tenant_id,
    now_epoch=current_unix_time,
)
```

The dependency graph must be built from verified signed delegation and identity records. Pass only payloads returned by `verify_revocation_jws`; the graph evaluator itself does not verify JWS signatures. The graph evaluator is deterministic local evaluation. The revocation layer adds consumer-signed exact-epoch acknowledgements, a registered consumer/key registry, a durable per-consumer outbox, strict epoch ordering, leased `SKIP LOCKED` claims, exponential retry with jitter, dead-letter handling, operator requeue, and queue-health metrics. Action acceptance remains fail-closed through the atomic v3 action/revocation lock. See `docs/revocation-delivery-v1.md` and `docs/revocation-outbox-v1.md`. The library supplies the coordinator and database state, but a scheduled worker process, outbound transport adapters, registration approval workflow and independent witnesses still need deployment.

## Dual-layer network and application identity binding

The `ada_ledger.binding` module binds the immediate authenticated transport peer to a separately verified application delegation. It requires the transport peer SPIFFE ID and connection ID from the live mTLS adapter, a JWT-SVID verified against an authenticated SPIFFE bundle, the application delegation chain, and a versioned server-side relay policy. The application principal is derived from the final delegation node; it is never accepted as a caller-supplied identity.

```python
from ada_ledger import verify_cross_layer_binding

binding = verify_cross_layer_binding(
    transport_peer_spiffe_id=tls_peer_spiffe_id,
    transport_connection_id=tls_connection_id,
    verified_svid=verified_workload_svid,
    expected_svid_audience="adae-gateway",
    delegation_chain=chain,
    trusted_root_keys=trusted_root_keys,
    expected_root_issuer="org:example",
    application_audience="payments-api",
    action="payment:read",
    resource="account:123",
    relay_policy=server_side_relay_policy,
    relay_policy_id="prod-relay-policy",
    relay_policy_version="12",
)
```

A gateway may carry an application principal different from its own network identity only when that exact pair is authorized by the server-owned relay policy. The cross-layer verifier itself checks the separately verified JWT-SVID, workload peer, OAuth subject and signed delegation chain; the production Anycorn ASGI host now extracts the live client certificate chain and attaches the verified SPIFFE peer to request state. The MCP authorization/revocation/execute handlers use that trusted state and never accept a caller-supplied `X-SPIFFE-ID`. The transport identity binding and signed delegation digest are included in durable authorization evidence and checked again before an adapter call. See `docs/cross-layer-binding-v1.md`, `docs/cross-layer-identity-and-spire-workload-api-v1.md` and `schemas/cross-layer-binding-v1.schema.json`.

## Merkle transparency and witness checkpoints

`src/ada_ledger/transparency.py` provides JCS-bound Merkle leaves, inclusion and consistency proofs, quorum-signed checkpoints, unique witness-key enforcement, and checkpoint chaining/monotonicity checks. See `docs/merkle-transparency-v1.md`. This is a reference implementation; no independent witness services or external checkpoint stores have been deployed, so it is not yet independently anchored provenance.

## Distributed persistence for delegation and revocation

`migrations/202611300002_distributed_delegation_revocation_transparency.sql` adds eight tenant-scoped append-only tables for delegation graph edges, cross-layer hop receipts, dual-signature responsibility records, monotonic revocation epochs/events, propagation acknowledgements, Merkle leaves, and witness checkpoints. `PostgresLedger` exposes typed append methods plus ordered pending-event and freshness queries. Migration 003 makes acknowledgement epoch binding exact. Migration 004 installs `ada_consume_action_bundle_v3`, which shares a tenant-scoped transaction advisory lock with revocation appends and refuses to consume the nonce or action receipt until the authenticated workload has acknowledged every current epoch. It also rechecks the request nonce and SVID expiry after obtaining the lock.

Migration 005 adds a tenant-scoped consumer registry and public-key lifecycle, durable outbox fan-out for active consumers, `FOR UPDATE SKIP LOCKED` leases, strict per-consumer epoch ordering, bounded retry/backoff, dead-letter state, append-only attempt history, operator requeue and queue-health queries. `RevocationPropagationWorker` loads the registered acknowledgement keys when no external key map is supplied, verifies the revocation event and consumer acknowledgement, and completes each outbox lease before claiming the next epoch. `RevocationWorkerService` adds a supervised async polling loop across tenant workers with bounded concurrency, per-tenant failure isolation, metrics callbacks and graceful `asyncio.Event` shutdown. The host still supplies the transport adapters, tenant worker configuration and process supervisor. Service-role credentials have SELECT-only access to queue tables; mutation occurs through restricted RPCs. PostgreSQL stores exact signed evidence but does not verify JWS signatures itself. See `docs/distributed-persistence-v1.md`, `docs/revocation-delivery-v1.md` and `docs/revocation-outbox-v1.md`.

## Responsibility and acceptance binding

The initial responsibility-binding protocol and JSON Schema are published in `docs/responsibility-binding-v1.md` and `schemas/responsibility-binding-v1.schema.json`. The profile binds a delegator's signed statement to an exact delegation digest, terms digest/version, authority basis, permitted and prohibited actions, resources, obligations, and validity interval. The delegatee separately signs acceptance of the exact statement digest.

The Python reference signer/verifier now verifies both Ed25519 signatures against trusted principal-to-key bindings, checks the exact signed delegation hop, tenant and authority-basis context, current terms digest/version, and scope attenuation. The verifier returns an evidence result only; callers must still enforce revocation, live policy, budgets, and executor binding. It does not determine legal capacity or enforceability. See `src/ada_ledger/responsibility.py`, `docs/responsibility-binding-v1.md`, and `schemas/responsibility-binding-v1.schema.json`.

## Interoperability adapters

**SPIFFE:** the first interop adapter parses stable SPIFFE IDs and validates JWT-SVIDs against an explicitly supplied, already-trusted SPIFFE bundle. It enforces the SPIFFE ID URI constraints, the JWT-SVID compact-JWS header restrictions, the required subject/audience/expiration claims, the trust-domain match, duplicate-free compact JWS JSON, and the bundle key use marker (jwt-svid). The current verifier supports the classic RSA, ECDSA, and RSA-PSS algorithm families; it does not yet support the ML-DSA algorithms listed in the latest SPIFFE JWT-SVID specification. The adapter does not discover trust bundles from untrusted token content; trust-domain-to-bundle association and bundle freshness remain operator-controlled.

**OAuth 2.0 Token Exchange (RFC 8693):** the context parser extracts the subject, current actor, nested prior actors, authorized-actor (may_act), audience, and scopes from claims that have already been cryptographically verified. Nested prior actors are preserved for audit history only; the RFC says they are not to be used for access-control decisions. The parser itself does not validate or authorize tokens.

**WIMSE:** as of 30 November 2026, the working group lists active drafts including architecture -09, identifier -04, workload credentials -03, and workload proof token -02. These are Internet-Drafts, not finalized RFCs, and may change; this release records alignment targets only and does not claim WIMSE conformance. A wire adapter should be versioned to the exact draft when the format stabilizes.

~~~python
from ada_ledger import parse_spiffe_id, verify_jwt_svid, extract_oauth8693_context

identity = parse_spiffe_id("spiffe://example.org/ns/prod/agent")
# bundle must be authenticated and pinned to identity.trust_domain
verified_svid = verify_jwt_svid(token, trust_domain="example.org", bundle=bundle, audience="adae")
# Only call this after verifying the OAuth token's signature and claims.
delegation = extract_oauth8693_context(verified_oauth_claims)
~~~

## MCP authorization and revocation gateway

The optional `mcp` extra provides an OAuth-protected Model Context Protocol resource server using the official MCP Python SDK v2. `ada_ledger.mcp_server.create_adae_mcp_server` exposes `adae_authorize_action` and `adae_check_revocation` over Streamable HTTP, publishes protected-resource metadata, derives tenant and subject from verified bearer-token claims, and applies per-tool scopes.

`ada_ledger.enterprise_authorization.PostgresMcpAuthorizationBackend` is the concrete backend. It resolves active tenant root-authority keys and principal capability policy from PostgreSQL, verifies the full Ed25519 delegation chain, checks every ancestor against legacy and monotonic revocation records, enforces the registered executor's fresh revocation watermark, applies signed call/spend ceilings, and reserves the action atomically with its revoked-chain check under the same tenant advisory lock. An allowed result includes the durable action JTI and digest receipt. The downstream executor must still enforce that receipt at the external side-effect boundary; ADAE does not itself complete a payment or cloud operation.

Install with `pip install '.[mcp]'`. See `docs/mcp-integration-v1.md` and `docs/enterprise-authorization-engine-v1.md` for the host wiring, policy/trust schema assumptions, SVID requirements, and remaining deployment boundaries. No live MCP service or production AWS/Supabase resource is provisioned by importing the package.

## Tool execution enforcement and replay prevention

ADAE 0.16.0 adds a separate `adae_execute_action` MCP tool that verifies the actual durable receipt at the tool boundary before any adapter can run. The executor derives tenant, subject and OAuth client from the verified token; it rechecks the action and parameter JCS/SHA-256 digests, verification evidence, resource/audience binding, executor SPIFFE workload identity and complete delegation ancestry. PostgreSQL serializes the one-time claim against revocation under the same tenant advisory lock. A unique execution-attempt key makes receipt replay fail closed across workers and process restarts.

Migration 006 adds immutable receipt context, one-time execution attempts, and append-only hash-linked outcome events. A committed claim precedes downstream invocation. The only permitted attempt transition is `claimed` to `succeeded`, `failed`, or `indeterminate`. ADAE deliberately does not claim exactly-once effects against arbitrary remote APIs: a crash or uncertain downstream response remains non-retryable until reconciled with the downstream system using the stable idempotency key. See `docs/execution-enforcement-v1.md`.

`PaymentReferenceExecutor` performs a synthetic payment in local memory; `CloudOperationReferenceExecutor` mutates only `sim://` resources. Neither calls a processor, bank, AWS, Azure or GCP. Run `python -m ada_ledger.demo --host 127.0.0.1 --port 8765` for the administrator dashboard and revocation drill. Export the evidence bundle and verify it offline with `adae-verify-evidence <bundle.json>`. The runnable demo uses an in-memory fixture identity/ledger and is not a production service. See `docs/enterprise-demo-v1.md`.

## Canonical JSON and evidence digests

All digest and signature payloads that require canonical JSON use RFC 8785 JSON Canonicalization Scheme through the pinned jcs 0.3.0 implementation. The ADAE wrapper rejects duplicate JSON properties, invalid Unicode surrogates, non-finite numbers, non-string object keys, and non-JSON Python types before canonicalization. It preserves array order and does not normalize Unicode. Object keys are ordered by UTF-16 code units, and number output follows ECMAScript IEEE-754 serialization.

Use canonical JSON bytes—not Python json.dumps(sort_keys=True)—as the input to hashes and signatures. Keep identifiers and exact high-precision amounts as JSON strings when they cannot be represented safely as IEEE-754 numbers. The RFC 8785 document is Informational, not an IETF Standards Track RFC; the implementation is aligned to its JCS algorithm, not a claim of standards-track certification.

~~~python
from ada_ledger import canonicalize_json, sha256_json

payload_bytes = canonicalize_json({"action": "transfer", "amount_minor": "9007199254740993"})
payload_digest = sha256_json({"action": "transfer", "amount_minor": "9007199254740993"})
~~~

## Trust-anchor lifecycle

The trust adapter implements tenant-scoped trust-anchor proposal, one-time Ed25519 proof-of-possession challenges, independent approval, activation, rotation overlap, suspension, and signed revocation. Public-key thumbprints use the RFC 7638 JWK thumbprint member set. Revocation objects are compact JWS using EdDSA and bind the issuer, tenant, key digest, reason, effective time, expiry, and unique JTI.

~~~python
from ada_ledger import SupabaseAccessTokenVerifier, TrustAnchorLifecycle

issuer = "https://<project-ref>.supabase.co/auth/v1"
verifier = SupabaseAccessTokenVerifier(
    issuer=issuer,
    jwks_url=issuer + "/.well-known/jwks.json",
    audience="authenticated",
)
lifecycle = TrustAnchorLifecycle(
    conninfo=SERVER_ONLY_DATABASE_URL,
    token_verifier=verifier,
)
~~~

The adapter accepts the user's raw access token, verifies its signature through the project's JWKS, checks issuer, audience, expiry and the authenticated role, and derives the actor UUID from the verified subject claim. It does not accept a caller-supplied actor UUID. The database lifecycle RPCs are SECURITY INVOKER and executable only by service_role; keep the database credential on the backend only.

**Required Auth configuration:** this verifier intentionally accepts only asymmetric ES256 and RS256 JWTs. The Supabase project must have an asymmetric signing key configured and exposed through its JWKS endpoint. If the project still signs access tokens with legacy HS256, verification fails closed; migrate the project's signing key before enabling these RPCs. The adapter does not embed or retrieve a shared JWT secret.

Rotation is two-person: the proposer cannot approve or activate their own anchor. The old key remains in retiring state only for the configured overlap, and historical public-key material is retained. Emergency revocation requires a separate active revocation_authority anchor and a cryptographically verified revocation JWS. The database stores the signed object for independent offline verification.

## Install and configure

```bash
pip install .
```

Use the direct PostgreSQL endpoint or Supavisor session pooler on port 5432 for the persistent ADAE host. The host rejects the transaction pooler on port 6543 because its long-lived psycopg pools require session semantics. Configure `sslmode=verify-full` and a trusted CA certificate in production.

The connected ADAE Supabase project has been bootstrapped with the reviewed baseline, the ordered ledger migrations, and sequence/default-privilege plus trigger-search-path hardening. The exact hosted migration history is mirrored under `supabase/migrations/`; use that CLI migration chain for subsequent schema changes. Migration 004 grants `service_role` the v3 atomic revocation/action function and revokes its execution grant on v2; migration 005 adds durable consumer registration and outbox RPCs. The production host still requires its database URL as a deployment secret and performs no schema changes at startup.

## Concurrency verification

The test suite includes an isolated PostgreSQL fixture and multi-connection race tests. The GitHub Actions workflow starts PostgreSQL 17 and runs two independent-session tests: concurrent child delegations sharing a one-call parent ceiling, and concurrent reuse of a tenant nonce. A green workflow run is required before treating those race tests as passed.

The crypto-policy PostgreSQL persistence tests require a fresh, fully migrated Supabase-layout database. For local runs, create that database with `tests/supabase_layout.py`, set `ADA_TEST_SCHEMA_DSN` to its connection string, install the PostgreSQL test dependencies (including `psycopg`), and run `pytest -q tests/test_crypto_policy_postgres.py`. The module skips during the generic unit suite unless `ADA_TEST_SCHEMA_DSN` is explicitly supplied; once that dedicated test DSN is set, missing `psycopg` is a configuration error. CI supplies this DSN only in the dedicated migrated-database integration step.

## AWS KMS Ed25519 signing

The optional `aws-kms` extra provides `KmsEd25519Signer`. It validates KMS key spec, usage and state; obtains the public key; signs JWS signing-input bytes using `ED25519_SHA_512` with `MessageType=RAW`; and exposes an Ed25519 OKP JWK. The private key is never exported from KMS. Messages larger than 4096 bytes are rejected rather than silently switching to Ed25519ph, which is not interchangeable with ordinary JWS EdDSA.

Install with `pip install '.[aws-kms]'`. The CloudFormation template at `infra/aws/kms-ed25519-signing-key.yaml` defines a least-privilege key policy and alias, but it is not deployed by this package. KMS keys and API calls are billable; provision only after explicit cost approval.

AWS KMS asymmetric Ed25519 keys do not support automatic key-material rotation. Rotate by creating a new key with a new immutable `kid`, onboarding its public key as a trust anchor, accepting old and new keys during a controlled overlap, switching issuance to the new key, and revoking the old key after the maximum credential lifetime. Retain old public keys for historical verification.

## Production OIDC, SPIFFE and PostgreSQL host runtime

ADAE 0.20.0 includes the production-host entrypoint in `ada_ledger.host_runtime`. The fixed-issuer OIDC/JWKS verifier validates the signature, exact issuer and MCP resource audience, expiry, subject, UUID tenant claim, client identity and scopes. The host config pins the JWKS endpoint and asymmetric algorithm allowlist; token headers cannot select a remote key URL. A SPIFFE material source supplies a current JWT-SVID and its trusted bundle. `RefreshingSpiffeJwtSvidProvider` re-fetches and verifies the SVID before each authorization, revocation check and execution, enforcing the configured trust domain, exact SPIFFE service identity and exact audience.

`PostgresLedger.assert_runtime_schema_ready()` verifies PostgreSQL 15+, database TLS (by default `sslmode=verify-full` plus the active backend TLS session), and the required trust, policy, revocation, receipt and execution relations/RPC functions before the MCP server is built. The runtime does not apply migrations. Apply migrations 001–006 in order through the customer's reviewed change process before startup.

See `docs/production-host-integration-v1.md` for environment configuration, the SPIRE projected-file source, customer adapter wiring, deployment example and preflight checklist. Production composition rejects ADAE's local payment/cloud simulators and requires explicit customer-owned adapters. It creates an ASGI app but does not provision cloud services, deploy a container, create credentials, or send real payments.

## Python container host

ADAE 0.20.0 adds `adae-host`, a managed ASGI lifecycle wrapper, database-backed readiness checks, and a non-root Dockerfile for a persistent Python service. The host forwards MCP startup/shutdown, closes the pool during shutdown, and exposes `/health/live` and `/health/ready`. Customer-owned identity sources and execution adapters are supplied through a trusted `ADAE_HOST_FACTORY=module:function` package; the container fails closed when that factory is absent or invalid. See `docs/python-container-hosting-v1.md`.

The Dockerfile is intended for a new standalone Railway service or another persistent Python container host. It does not create the Railway project, expose a public domain, configure customer secrets, or deploy automatically.

### AWS RDS IAM authentication

The optional `aws-rds` extra provides a Psycopg pool password callback that mints a fresh RDS IAM auth token for each new database connection using the host's AWS role. It requires the exact RDS endpoint, no static password, and `sslmode=verify-full`; it does not provision RDS or configure database IAM grants. See `docs/production-host-integration-v1.md`.

## Historical verification reports

The enterprise MCP authorization backend and receipt-verifying execution gateway are covered by unit tests for signed-chain verification, tenant policy, trust-anchor binding, revocation checks, budgets and fail-closed behavior. The latest reproducible local clean-database run on **2026-12-02**, bound to commit `783bd60`, passed **529 tests, 13 skipped and 2 warnings** against disposable PostgreSQL 17.12. All eight evaluator stages passed, including **97/97** fresh-schema integration tests and **58/58** open 0.21 protocol vectors. The six versioned conformance profiles ran three times for **474/474 vector executions** with zero failures or adapter errors; the new scoped revocation-request profile contributed **66/66** executions (22 cases × 3 runs). The database-backed red-team suite blocked **16/16** attacks with zero escapes. The same clean bootstrap verifier applied the hosted baseline plus the explicitly pending local migration and confirmed 32 RLS-enabled tables, 32 policies and hardened ACLs. The run includes independent-OS-process claim contention, worker termination after downstream effects, and deterministic TCP network-fault injection. The current evaluator, repeated benchmark and red-team reports are [preserved here](../docs/benchmark-evidence/2026-12-02/security-engineer-evaluation-0.23.json), [here](../docs/benchmark-evidence/2026-12-02/security-engineer-benchmark-0.23.json) and [here](../docs/benchmark-evidence/2026-12-02/security-engineer-redteam-0.23.json). The complete [2026-12-02 evidence-pack index](../docs/benchmark-evidence/2026-12-02/README.md) also links the independent Go request and local SPIRE/CA-rotation reports.

During the TCP partition, one consumer remained at acknowledgement epoch 0 and failed the freshness gate while a second consumer advanced through epochs 1 and 2. After recovery, the delayed consumer received epoch 1 before epoch 2; the lost-ack retry did not duplicate the event-keyed downstream effect. These are local software tests, not independent security certification or proof of a deployed production service. The production ASGI host can require mTLS through pinned Anycorn 0.20.1, independently verify the peer certificate chain and SPIFFE allowlist, and attach verified identity to request state. SPIRE-backed X.509 listener rotation now selects a complete, immutable TLS context on each new SNI handshake and validates peers against the latest trust snapshot on each request. It supports old/new CA overlap, SVID rotation, trust-root pruning, server/peer CRL enforcement and fail-closed rollback without rebinding the listener. Customer SPIRE connectivity, live CRL publication/revocation, host restarts under sustained load, cross-region propagation and real customer execution adapters remain open. The ADAE Supabase project was intentionally bootstrapped; no customer records were inserted, and no production ADAE host, AWS resource or Cloudflare deployment was changed.

GitHub Actions run #110 passed commit `58ecdc9` with 262 tests, all 103 conformance vectors and both scoped MCP scenarios. GitHub Actions run #111 passed commit `7aa5502` with **263 tests**, lint and compilation, all 103 conformance vectors, and both scoped official MCP scenarios (1/1 each, zero failures and zero warnings). GitHub Actions run #113 passed the prior X.509-SVID milestone (270 tests). GitHub Actions run #115 passed the prior 281-test ASGI mTLS/Supabase milestone, including the clean Supabase bootstrap security gate and all four conformance profiles. GitHub Actions run #117 passed the 300-test cross-layer/SPIRE milestone, including all four conformance profiles, the Supabase bootstrap security gate and both scoped official MCP checks.

## Supabase deployment

The standalone ADAE schema is mirrored under `supabase/migrations/` using the exact migration versions currently recorded by the connected ADAE Supabase project. The project is PostgreSQL 17 in `us-east-1`; the initial install now contains 32 ADAE tables, all with RLS enabled, and 32 tenant/deny policies. Internal sequence grants and future public-object defaults are hardened; Supabase security checks report no warnings after pinning execution trigger search paths.

The repository includes `scripts/verify_supabase_bootstrap.sh` for clean local PostgreSQL 17 verification only. It rejects remote hosts and non-empty databases. The production Python host expects `SUPABASE_DB_URL` as a deployment secret with `sslmode=verify-full` and a direct/session endpoint on port 5432; it never applies schema migrations during startup.

When `ADAE_REQUIRE_MTLS=true`, the host uses pinned Anycorn 0.20.1, requires a TLS client certificate, independently validates the SPIFFE certificate chain and exact workload allowlist, and places the verified peer in ASGI request state. The default Uvicorn path remains unchanged when mTLS is disabled.

## Cross-layer identity enforcement and SPIRE Workload API

The production MCP path can now require a cryptographic binding across the live mTLS peer certificate, a separate signed SPIFFE JWT-SVID, the verified OAuth subject, and the terminal principal in the signed delegation chain. `adae_authorize_action` and `adae_check_revocation` verify the full binding; `adae_execute_action` re-verifies the live peer/JWT-SVID/OAuth identity and compares it with the durable authorization receipt before an adapter can run. The PostgreSQL authorization backend has its own mandatory binding gate when configured for production. Caller-supplied `X-SPIFFE-ID` and forwarded certificate headers are ignored; the `X-SPIFFE-JWT-SVID` header is only an untrusted credential, cryptographically checked against the SPIRE trust bundle.

The new `spire` optional dependency provides a client for the official SPIFFE Workload API gRPC service over a Unix socket. It fetches audience-bound JWT-SVIDs and streams full JWT trust-bundle snapshots; a new snapshot replaces the old one, and stale/unavailable bundle state fails closed. The client reconnects with bounded backoff and is closed with the host runtime.

To enable production enforcement, configure `ADAE_REQUIRE_MTLS=true` and `ADAE_REQUIRE_CROSS_LAYER_BINDING=true`, the SPIRE UDS (`ADAE_SPIFFE_WORKLOAD_API_SOCKET`), transport trust domain/audience, a private root-delegation JWK file and a private relay-policy file. See [`docs/cross-layer-identity-and-spire-workload-api-v1.md`](../docs/cross-layer-identity-and-spire-workload-api-v1.md) for formats and rollout steps. The JWT and X.509 Workload API clients were tested against a disposable official SPIRE v1.16.0 server/agent over a real Unix socket, in addition to local gRPC fixtures. The X.509 client validates SVID key binding, certificate paths, snapshot replacement and published CRLs. The inbound Anycorn listener now supports SPIRE-backed SNI context rotation without rebinding the listener, including CA overlap and old-root pruning. See [`docs/spiffe-x509-tls-rotation-v1.md`](../docs/spiffe-x509-tls-rotation-v1.md) for configuration and the runbook. A disposable live SPIRE v1.16.0 + Anycorn 0.20.1 test passed with a DNS-SAN server SVID, verified request peer and connection binding; a no-certificate client was rejected during TLS handshake. The final fresh PostgreSQL 17.12 run passed **318 Python/PostgreSQL tests** and **309/309 conformance vector executions** (four profiles × three repetitions). Live customer CRL publication, OCSP and customer trust-domain deployment remain open.

A fresh 2026-12-02 live test exercises **independent** SPIRE-issued client and server workloads (separate Unix UIDs and distinct SPIFFE IDs), mutual-TLS verification in both directions and a protected HTTP 200 response. The same disposable SPIRE run exercises the independent Go cross-layer verifier against the real Workload API: it fetches an X.509-SVID and JWT-SVID for the client, verifies both on the server, binds the peer SPIFFE ID to the terminal three-hop delegation principal and ignores deliberately forged identity/principal headers. It then rotates SPIRE's disk upstream CA through the real prepare/activate/taint/revoke lifecycle, verifies a two-root overlap and one-root post-prune bundle, re-attests the agent, and proves that the old client credential is rejected before the server dispatches the request to its HTTP handler, the fresh client succeeds, and the old server credential fails certificate verification. The Go cross-layer verifier also passes again after rotation. The full disposable workload/CA-rotation output is preserved in [the independent SPIRE workload evidence](../docs/benchmark-evidence/2026-12-02/live-spire-independent-workloads-0.23.json); the scoped revocation-request Go/Python and database evidence is in [the request-profile evidence](../docs/benchmark-evidence/2026-12-02/scoped-revocation-request-0.23.json). Reproduce it with [`scripts/run_live_spire_independent_workloads.sh`](../scripts/run_live_spire_independent_workloads.sh); see the [Go/SPIRE/CA-rotation evidence](../docs/benchmark-evidence/2026-12-02/live-spire-go-ca-rotation-v1.json), the [focused CA-rotation evidence](../docs/benchmark-evidence/2026-12-02/live-spire-ca-rotation-v1.json), the [earlier Go cross-layer run](../docs/benchmark-evidence/2026-12-02/live-spire-go-cross-layer-v1.json), the [full SPIRE validation report](../docs/spire-x509-live-validation-and-competitive-benchmark-2026-12-01.md), and the [commit-bound PostgreSQL/red-team evaluator run](../docs/benchmark-evidence/2026-12-02/security-engineer-evaluation-0.23-live-spire.json). This live run received zero CRLs from the Workload API, so SPIRE-published CRL/leaf revocation remains a separate gate. The lab's application principal is a fixed trusted test fixture, not a live OAuth integration; no customer or hosted trust domain was used.

For shared multi-host X.509 CRL anti-rollback, ADAE now offers a PostgreSQL state backend alongside the protected local POSIX file store. It requires the reviewed 20261203011500 migration, guarded function grants and sslmode=verify-full; each issuer's high-water update is serialized in a database transaction. The stable issuer-name plus Subject Key Identifier digest prevents same-key CA reissuance from resetting the counter, while dual-writing the earlier certificate-fingerprint alias preserves existing draft state. The 11-test PostgreSQL suite includes 12 simultaneous independent database clients, atomic multi-issuer conflict handling and restricted service_role/anon boundaries. See [the shared CRL state runbook](../docs/x509-crl-shared-state-v1.md) and [machine-readable CRL evidence](../docs/benchmark-evidence/2026-12-02/x509-crl-validation-v1.json). This does not claim protection against a privileged database snapshot rollback or prove that the tested live SPIRE Workload API publishes CRLs; that live lab returned zero CRLs.

## Open identity and delegation conformance

ADAE's independently usable Apache-2.0 `adae_conformance` package now has seven versioned profiles: `adae.spiffe-jwt-svid.v1` (22 vectors), `adae.delegation-chain.v1` (29 vectors), `adae.cross-layer-binding.v1` (17 vectors), `adae.revocation-freshness.v1` (35 vectors), `adae.revocation-event.v1` (33 vectors), `adae.revocation-request.v1` (22 vectors), and `adae.revocation-epoch-chain.v1` (16 vectors). The profiles use a sync/async adapter contract and emit redacted JSON/JUnit reports. See [CONFORMANCE.md](../CONFORMANCE.md), the [delegation-chain profile specification](../docs/delegation-chain-conformance-v1.md), the [cross-layer binding profile specification](../docs/cross-layer-binding-conformance-v1.md), the [revocation freshness profile specification](../docs/revocation-freshness-conformance-v1.md), the [signed revocation-event profile specification](../docs/revocation-event-conformance-v1.md), the [scoped revocation-request profile](../docs/revocation-request-conformance-v1.md), the [durable epoch-chain profile](../docs/revocation-epoch-chain-conformance-v1.md), and the [benchmark and red-team plan](../docs/competitive-benchmark-plan-v1.md).

CI now runs all seven profiles alongside the Python/PostgreSQL tests and selected official MCP scenarios using the pinned upstream runner `@modelcontextprotocol/conformance@0.1.11`. The 2026-12-01 historical four-profile run used a fresh PostgreSQL 17.12 database, passed 309 Python/PostgreSQL tests and all 103 then-published profile vectors in each of three repetitions (309/309 measured executions); the signed revocation-event profile was added on 2026-12-02 and has its own 33-case reference/Go validation. A separate MCP active-suite run had 9 fully passing scenarios and 21 failing scenarios (11 successful checks and 21 failed checks); the all-suite run had 9 fully passing scenarios and 23 failing scenarios. Most failures exercise optional/general MCP features not exposed by ADAE’s constrained authorization server. See [`docs/spire-x509-live-validation-and-competitive-benchmark-2026-12-01.md`](../docs/spire-x509-live-validation-and-competitive-benchmark-2026-12-01.md) for full pass/fail breakdown, live SPIRE evidence, and vendor-test status. This is scoped interoperability evidence only—not full MCP certification, a commercial vendor comparison, independent security certification, or a production assessment.

The conformance runner now emits report schema v1.2: per-vector elapsed time, p50/p95/p99 latency, and a SHA-256 corpus fingerprint, plus target/version/region/environment metadata. On the local 2-vCPU/8-GiB sandbox, three warmed repetitions of the in-process ADAE reference verifier passed all 309 measured vectors: SPIFFE JWT-SVID (p50 0.132 ms / p95 0.202 ms / p99 0.490 ms), delegation chain (0.352 / 0.446 / 0.660 ms), cross-layer binding (0.158 / 0.574 / 0.685 ms), and revocation freshness (0.026 / 0.163 / 0.215 ms). These are sequential in-process reference measurements, not end-to-end service latency or a comparison against AWS, Google, Microsoft, Aembit or another vendor. Use `scripts/run_verification.sh` with `ADA_TEST_DATABASE_URL` set to a fresh disposable PostgreSQL database to reproduce the full test and benchmark run; it writes the aggregate report under `build/verification/`.
