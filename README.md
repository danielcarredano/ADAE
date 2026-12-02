# ADAE — Agent Delegation Attestation Engine

[![CI](https://github.com/shshhsdans-alt/New-project-/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shshhsdans-alt/New-project-/actions/workflows/ci.yml)
[![CodeQL](https://github.com/shshhsdans-alt/New-project-/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/shshhsdans-alt/New-project-/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/shshhsdans-alt/New-project-/badge)](https://scorecard.dev/viewer/?uri=github.com/shshhsdans-alt/New-project-)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> **Status: alpha (0.x).** APIs, SQL and wire formats may change before 1.0. ADAE has **not** had an independent security audit. Known gaps are listed honestly in the [threat model](docs/threat-model.md#7-residual-risks). Do not use it as the only control in front of money, production infrastructure or regulated data.

## What it is

ADAE decides, at the moment an AI agent tries to act, whether that exact request is backed by unbroken, unrevoked and sufficiently narrow authority from a principal you trust, and records evidence that a third party can check later. It verifies Ed25519-signed multi-hop delegation chains (`adae-delegation/1`) in which every hop can only narrow scope and budgets, binds the caller's workload identity (SPIFFE / mTLS, OAuth, RFC 9421 HTTP signatures) to the delegated principal, enforces revocation and budgets atomically per request in PostgreSQL, gates tool execution with one-time receipts, and exports evidence for offline verification. It ships as a Python library (`ada_ledger`), a PostgreSQL schema, an MCP (Model Context Protocol) authorization gateway, and normative specifications with JSON Schemas.

## Design goals and honest status

| # | Goal | Status on `main` |
|---|---|---|
| G1 | **Dual-layer binding**: bind the network identity (mTLS peer / SPIFFE ID) and the application identity (delegated principal) of every request | **Partial.** Implemented and tested as a library (`verify_cross_layer_binding`); not yet enforced on the MCP request path, and access tokens are not yet sender-constrained. Wiring is in progress. |
| G2 | **Multi-hop scope attenuation**: each hop can only narrow audience, actions, resources, validity, depth, calls and spend | **Implemented** in `delegation.py` and enforced on the enterprise MCP path, with budgets counted atomically against every ancestor. Closing the low-level HTTP-bundle path gap is in progress. |
| G3 | **Per-request, fail-closed revocation**, including on keep-alive / streaming connections | **Partial.** Delegation revocation is checked per request under the same database lock as acceptance, independent of connection lifetime, and fails closed when a consumer is stale. Key and identity revocation at acceptance/execution is in progress. |
| G4 | **Independent (non-self-attested) provenance** | **Not yet.** Correct RFC 9162 Merkle proofs and checkpoint code exist, but evidence is unsigned, the log is not written on acceptance, and there are no external witnesses. |
| G5 | **Cross-organisation liability binding** | **Partial.** Dual-signature responsibility records (delegator statement + delegatee acceptance) are implemented and tested as a library; not yet required at acceptance; not a legal instrument. |

The detailed reasoning, residual risks and planned fixes are in [`docs/threat-model.md`](docs/threat-model.md). The standards mapping is in [`docs/standards-alignment.md`](docs/standards-alignment.md) (alignment, not certification).

## Quickstart

Requirements: Docker with Compose v2.

```bash
git clone https://github.com/shshhsdans-alt/New-project-.git adae && cd adae
make quickstart
```

This starts PostgreSQL 17 with `pgcrypto` in the `extensions` schema (the production Supabase layout), applies the baseline schema and every migration exactly once, and runs the demo at <http://127.0.0.1:8765>. Without `make`:

```bash
docker compose up -d --wait db      # PostgreSQL 17 on 127.0.0.1:55432
docker compose run --rm migrate     # baseline + migrations, idempotent
docker compose up demo              # http://127.0.0.1:8765
```

Then, from a Python 3.11+ virtual environment:

```bash
make install       # pip install -e ".[test]" plus ruff and jsonschema
make test-pg       # full suite (223 tests) against the quickstart database
make schema-check  # delegation JSON Schema vs. the reference verifier
make clean         # stop and delete the database volume
```

What the demo is and is not: the dashboard, its ledger and its payment/cloud executors are **in-memory simulations** (`docs/enterprise-demo-v1.md`). They move no money and touch no cloud. The demo has no authentication; keep it on `127.0.0.1`. The PostgreSQL container is there so you can inspect the real schema (`make psql`) and run the integration tests. Known issue: on this production-style layout, `ada_complete_action_execution_v1` fails because migration 006 calls an unqualified `digest()`; the fix is in progress.

## Documentation

| Topic | Document |
|---|---|
| Delegation envelope (normative) | [`docs/protocol-profile-adae-delegation-v1.md`](docs/protocol-profile-adae-delegation-v1.md), [`schemas/delegation-envelope-v1.schema.json`](schemas/delegation-envelope-v1.schema.json) |
| Cross-layer (network + application) binding | [`docs/cross-layer-binding-v1.md`](docs/cross-layer-binding-v1.md), [`schemas/cross-layer-binding-v1.schema.json`](schemas/cross-layer-binding-v1.schema.json) |
| Responsibility / liability binding | [`docs/responsibility-binding-v1.md`](docs/responsibility-binding-v1.md), [`schemas/responsibility-binding-v1.schema.json`](schemas/responsibility-binding-v1.schema.json) |
| Revocation delivery and outbox | [`docs/revocation-delivery-v1.md`](docs/revocation-delivery-v1.md), [`docs/revocation-outbox-v1.md`](docs/revocation-outbox-v1.md) |
| Merkle transparency | [`docs/merkle-transparency-v1.md`](docs/merkle-transparency-v1.md) |
| Persistence and migrations | [`docs/distributed-persistence-v1.md`](docs/distributed-persistence-v1.md), [`database/baselines/README.md`](database/baselines/README.md) |
| MCP gateway and authorization engine | [`docs/mcp-integration-v1.md`](docs/mcp-integration-v1.md), [`docs/enterprise-authorization-engine-v1.md`](docs/enterprise-authorization-engine-v1.md) |
| Execution enforcement | [`docs/execution-enforcement-v1.md`](docs/execution-enforcement-v1.md) |
| Production host integration | [`docs/production-host-integration-v1.md`](docs/production-host-integration-v1.md), [`infra/aws/kms-ed25519-signing-key.yaml`](infra/aws/kms-ed25519-signing-key.yaml) |
| Demo | [`docs/enterprise-demo-v1.md`](docs/enterprise-demo-v1.md) |
| Threat model / standards | [`docs/threat-model.md`](docs/threat-model.md), [`docs/standards-alignment.md`](docs/standards-alignment.md) |
| Project | [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), [`RELEASING.md`](RELEASING.md) |

## Security boundary (read before integrating)

- **Use the verified path.** `PostgresMcpAuthorizationBackend.authorize_action` verifies the full delegation chain against tenant root keys, checks revocation of every ancestor, applies tenant policy and budgets, and reserves the action atomically. The lower-level `PostgresLedger.verify_and_consume_http_bundle` / `consume_bundle` authenticate the *caller* but **accept caller-supplied delegation digests and ceilings without verifying the chain or delegation revocation**. Only call them after doing that verification yourself; a single verified acceptance API is in progress.
- **Chain verification is not authorization.** `verify_delegation_chain` proves cryptographic continuity and static attenuation only. You must also bind the caller to the final delegatee, check live revocation, prevent replay, consume budgets atomically and require executor receipts ([spec §7](docs/protocol-profile-adae-delegation-v1.md#7-relying-party-obligations-beyond-chain-verification)).
- **Trust inputs are yours.** Root keys, SPIFFE bundles, OIDC issuers/JWKS and relay policies must come from authenticated configuration, never from request content.
- **Tenant identity.** The MCP path takes `tenant_id` from a verified token claim. Make sure users cannot influence that claim at your IdP.
- **Database credentials** (`service_role`, RDS IAM) are backend-only. SQL RPCs are granted to `service_role` only. Use `sslmode=verify-full`.

## Components

### Delegator-bound multi-hop delegation

Each child envelope is signed by the exact public key its parent delegated, binds the complete signed parent by digest, and must attenuate audience, actions, resources, validity, hop depth, call ceiling, spend ceiling and currency. The verifier requires an out-of-band root key and root principal and checks the requested audience, action and resource at every hop.

```python
from ada_ledger import verify_delegation_chain

verified_ids = verify_delegation_chain(
    chain,
    trusted_root_keys={"root-kid": root_public_jwk},   # keys for this root issuer only
    expected_root_issuer="org:example",
    expected_audience="payments-api",
    required_action="payment:read",
    required_resource="account:123",
)
```

### Dual-layer network and application identity binding

`verify_cross_layer_binding` requires the transport peer SPIFFE ID and connection ID from the live mTLS adapter, a JWT-SVID verified against an authenticated SPIFFE bundle, the delegation chain, and a versioned server-side relay policy. The application principal is derived from the final delegation, never accepted from the caller. Include the resulting `binding_digest` in the body protected by the RFC 9421 signature. This module does not terminate TLS or extract certificate SANs. See [`docs/cross-layer-binding-v1.md`](docs/cross-layer-binding-v1.md).

```python
from ada_ledger import verify_cross_layer_binding

binding = verify_cross_layer_binding(
    transport_peer_spiffe_id=tls_peer_spiffe_id, transport_connection_id=tls_connection_id,
    verified_svid=verified_workload_svid, expected_svid_audience="adae-gateway",
    delegation_chain=chain, trusted_root_keys=trusted_root_keys, expected_root_issuer="org:example",
    application_audience="payments-api", action="payment:read", resource="account:123",
    relay_policy=server_side_relay_policy, relay_policy_id="prod-relay-policy", relay_policy_version="12",
)
```

### HTTP request signatures (RFC 9421)

Built on `http-message-signatures` 3.0.0. Covers method, authority, target URI, Content-Type and Content-Digest (verified against the exact body bytes), with a short created/expires window, application tag, immutable key ID and per-request nonce. Signing can be delegated to the AWS KMS Ed25519 signer so the private key stays in KMS. The ledger entrypoint verifies the workload's JWT-SVID, resolves the executor key bound to that SPIFFE ID, verifies the signature, compares the JCS body to the bundle, and consumes the nonce in the same transaction as acceptance. TLS is still required; signatures provide integrity and authenticity, not confidentiality.

```python
from ada_ledger import sign_http_message, verify_jwt_svid

sign_http_message(prepared_request, body=body, signer=executor_kms_signer,
                  nonce=one_time_nonce, created=created_at, expires=expires_at)
verified_svid = verify_jwt_svid(svid_token, trust_domain=trust_domain,
                                bundle=trusted_bundle, audience="adae-action-api")
```

### Revocation

Signed revocation objects (compact JWS, EdDSA) cover the ADAE subject types. `compute_revocation_cascade` evaluates already-verified revocations against a delegation-parent graph: a revoked parent invalidates descendants; a revoked child does not affect its parent or siblings. Delivery uses monotonic per-tenant epochs, consumer-signed exact-epoch acknowledgements, a durable per-consumer outbox with `FOR UPDATE SKIP LOCKED` leases, retry with jitter, dead-lettering and operator requeue (`RevocationPropagationWorker`, `RevocationWorkerService`). Action acceptance (`ada_consume_action_bundle_v3`) shares a tenant advisory lock with revocation append and refuses to proceed until the consumer has acknowledged every current epoch. The host supplies transport adapters, worker configuration and a process supervisor. See [`docs/revocation-delivery-v1.md`](docs/revocation-delivery-v1.md) and [`docs/revocation-outbox-v1.md`](docs/revocation-outbox-v1.md).

### MCP authorization gateway and execution enforcement

The optional `mcp` extra provides an OAuth-protected MCP resource server (official MCP Python SDK v2) exposing `adae_authorize_action`, `adae_check_revocation` and `adae_execute_action` over Streamable HTTP, with protected-resource metadata and per-tool scopes. Tenant and subject are derived from verified bearer-token claims. `adae_execute_action` re-verifies the durable receipt at the tool boundary (action and parameter digests, audience/resource, executor SPIFFE identity, full ancestry, revocation) and records a one-time claim before any adapter runs; attempts move only from `claimed` to `succeeded`, `failed` or `indeterminate`. ADAE does not claim exactly-once effects against remote APIs. Install with `pip install '.[mcp]'`. See [`docs/mcp-integration-v1.md`](docs/mcp-integration-v1.md), [`docs/enterprise-authorization-engine-v1.md`](docs/enterprise-authorization-engine-v1.md) and [`docs/execution-enforcement-v1.md`](docs/execution-enforcement-v1.md).

### Responsibility binding

A delegator signs a statement bound to one exact delegation digest, terms digest/version, authority basis, permitted and prohibited actions, resources, obligations and validity; the delegatee separately signs acceptance of that exact statement. The verifier returns evidence, not authorization, and does not establish legal capacity or enforceability. See [`docs/responsibility-binding-v1.md`](docs/responsibility-binding-v1.md).

### Merkle transparency

`transparency.py` provides JCS-bound leaves, RFC 9162 inclusion and consistency proofs, quorum-signed checkpoints with unique witness keys, and checkpoint monotonicity checks. It is a reference implementation: no independent witnesses or external checkpoint stores are deployed, so it is not yet independent provenance. See [`docs/merkle-transparency-v1.md`](docs/merkle-transparency-v1.md).

### Canonical JSON

All signed and hashed JSON uses RFC 8785 JCS through the pinned `jcs` 0.3.0, behind a strict input profile that rejects duplicate properties, invalid surrogates, non-finite numbers, non-string keys and non-JSON types. Use canonical bytes, not `json.dumps(sort_keys=True)`. Keep identifiers and large exact amounts as strings when they exceed IEEE-754 safe integers. RFC 8785 is Informational; ADAE implements its algorithm and claims no standards-track certification.

### Trust-anchor lifecycle

Tenant-scoped trust anchors go through proposal, one-time Ed25519 proof-of-possession, independent approval, activation, rotation overlap, suspension and signed revocation. Rotation is two-person: the proposer cannot approve or activate their own anchor. Thumbprints use RFC 7638. The Supabase adapter (`SupabaseAccessTokenVerifier`) accepts only asymmetric ES256/RS256 access tokens via the project JWKS and derives the actor from the verified `sub`; projects still on HS256 fail closed.

### Interoperability adapters

- **SPIFFE:** SPIFFE ID parsing and JWT-SVID validation against an explicitly supplied, already-trusted bundle (RSA, ECDSA, RSA-PSS; ML-DSA not yet supported). No key discovery from token content.
- **OAuth 2.0 Token Exchange (RFC 8693):** extracts subject, actor chain, `may_act`, audience and scopes from **already verified** claims. Nested prior actors are kept for audit only, as the RFC requires.
- **WIMSE:** the IETF WIMSE drafts are alignment targets only; ADAE claims no WIMSE conformance.

### AWS KMS Ed25519 signing

The `aws-kms` extra provides `KmsEd25519Signer`: it validates key spec (`ECC_NIST_EDWARDS25519`), usage and state, signs with `ED25519_SHA_512` and `MessageType=RAW`, and refuses messages over 4096 bytes rather than switching to Ed25519ph. The CloudFormation template [`infra/aws/kms-ed25519-signing-key.yaml`](infra/aws/kms-ed25519-signing-key.yaml) creates such a key with a least-privilege key policy (admin cannot sign; signer can only `Sign` with pure Ed25519 / RAW). It is not deployed by this package; KMS keys and calls are billable. KMS Ed25519 keys do not rotate automatically: rotate by creating a new key with a new `kid`, onboarding it as a trust anchor, overlapping, switching issuance, and revoking the old key after the maximum credential lifetime.

### Production host runtime

`ada_ledger.host_runtime` composes a fixed-issuer OIDC/JWKS verifier (pinned JWKS URL and algorithm allowlist), a refreshing SPIFFE JWT-SVID provider, and `PostgresLedger.assert_runtime_schema_ready()` (PostgreSQL 15+, TLS, required relations and RPCs) before building the MCP app. Production composition rejects the local simulators and requires customer-owned executors. The `aws-rds` extra mints a fresh RDS IAM token per connection and requires `sslmode=verify-full`. See [`docs/production-host-integration-v1.md`](docs/production-host-integration-v1.md).

## Install and database setup

```bash
pip install .                      # core
pip install '.[mcp]'               # MCP gateway
pip install '.[aws-kms,aws-rds]'   # AWS signer and RDS IAM auth
```

The package is not yet published on PyPI; releases will be signed and published as described in [`RELEASING.md`](RELEASING.md).

For a **new** database, apply `database/baselines/adae_public_schema_snapshot.sql` and then every file in `migrations/` in filename order (this is what `docker/postgres/migrate.sh` does, and it is verified on PostgreSQL 17). Apply migrations through your reviewed change process; the runtime never applies them. Use the direct PostgreSQL endpoint for long-lived workers, or a transaction pooler for short-lived workers (prepared statements are disabled with `prepare_threshold=None`). Configure `sslmode=verify-full` with a trusted CA. Do not apply these migrations to an existing project without reviewing them against its current schema.

## Testing

- `make test`: unit tests; the PostgreSQL module is skipped without a database.
- `make test-pg`: full suite against PostgreSQL 17, including 20 multi-connection race and atomicity tests (shared parent budgets, nonce reuse, revocation/acceptance ordering, execution claims). The latest clean run passed **223 tests**.
- CI runs lint, compile, the delegation schema check and the full suite against a PostgreSQL 17 service on every pull request, plus `pip-audit`, dependency review, CodeQL and OpenSSF Scorecard.

These are software tests, not an independent security assessment, and they do not prove a deployed production service. Note that the CI test fixture installs `pgcrypto` in `public`, which differs from the production layout used by the quickstart.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [`NOTICE`](NOTICE). Contributions are accepted under the same license with a DCO sign-off ([`CONTRIBUTING.md`](CONTRIBUTING.md)).
