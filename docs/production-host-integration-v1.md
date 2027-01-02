# ADAE 0.17.0 Production Host Integration v1

**Reference database setup:** Apply the shipped baseline and active migrations in order with `make up`. The 0.18 SQL under `database/legacy` is retained for historical fixtures only: applying it to v4 would replace protected execution functions. Supply an authenticated per-request peer and responsibility provider and a durable receipt signer when constructing a protected host.

ADAE 0.17.0 provides a production-host composition path for its existing authorization and execution engine. The runtime connects a fixed-issuer OIDC access-token verifier, a refreshable SPIFFE JWT-SVID provider, PostgreSQL readiness checks, the tenant-bound authorization backend, the receipt-verifying execution gateway, and customer-owned tool adapters.

This release is a host integration library, not a deployed service. It does not create cloud resources, run migrations, enroll SPIRE workloads, provision customer trust roots, configure an identity provider, or call a payment processor. A customer remains responsible for those environment-specific steps and for a security review before a pilot.

## Security boundaries

### Agent identity: fixed-issuer OIDC/JWKS

`OidcJwksTokenVerifier` implements the MCP SDK's `TokenVerifier` interface. It pins the issuer, JWKS URI, resource audience, claim names, and asymmetric algorithm allowlist supplied by host configuration. It verifies the JWT signature and issuer/audience/time claims before constructing the MCP `AccessToken`.

The default token profile requires:

- `iss`, `sub`, `aud`, `iat`, and `exp`;
- an application-configured UUID tenant claim (default `tenant_id`);
- an application-configured client identity claim (default `client_id`);
- a scope claim (`scope` space-delimited string, or `scp` when the default is used).

The configured resource URL must exactly match the audience. A multi-audience token also needs a matching `azp`/client ID. The token cannot choose a `jku`, `x5u`, issuer, or JWKS endpoint. Network JWKS fetches use the configured HTTPS endpoint and run off the MCP event loop. Invalid credentials return `None` to the MCP authentication layer. The verifier validates JWT signature and expiry; it does not query the IdP's token-introspection/revocation endpoint. Use short-lived access tokens or inject a customer `TokenVerifier` that also enforces immediate IdP-side token revocation. Configure alternative claim names or supply a separately verified `TokenVerifier` for an IdP with a different access-token profile; do not weaken issuer, audience, tenant, client, or scope validation to make a token fit.

### ADAE workload identity: refreshed SPIFFE JWT-SVID

`RefreshingSpiffeJwtSvidProvider` calls a host-owned `SpiffeJwtSvidMaterialSource` on every protected operation. It verifies the returned JWT-SVID with the existing `verify_jwt_svid` function against an explicitly trusted bundle, exact trust domain, configured full SPIFFE service ID, and exact service audience. The provider rejects an unexpected SPIFFE subject and does not accept a trust bundle URL from JWT content.

`FileSpiffeJwtSvidSource` is a reference source for a workload agent or sidecar that projects a current JWT-SVID token and a trust bundle into regular files. It re-reads both files on each operation, rejects symlinks and oversized files, requires the token file not be group/world accessible, and rejects a bundle writable by group/others. Mount the projection read-only and restrict the parent directory to the ADAE process. The reference reader deliberately requires regular file paths and rejects symlinks; a platform projection that uses symlinks needs a trusted sidecar that copies refreshed material into a protected regular-file location, or a dedicated Workload API adapter. The trust bundle must be obtained from the trusted SPIRE installation or another operator-authenticated distribution path; a JSON file is not inherently an authenticated bundle.

For deployments using SPIRE Workload API over its Unix socket, implement `SpiffeJwtSvidMaterialSource.fetch(audience=...)` as a small host adapter that calls the authenticated workload API for that exact audience and returns its SVID plus the current trust-domain bundle. Do not expose the SPIRE socket or bearer token to agent-controlled code. The included source is a projected-file adapter, not a Workload API gRPC client.

The authorization backend and execution gateway each refresh the SVID before use and again before adapter invocation. The workload SPIFFE ID must remain stable during rotation; only the short-lived JWT-SVID and signing key may rotate. A failed refresh, wrong audience, changed identity, stale/expired token, or bundle verification failure blocks the operation.

### Transport workload identity: SPIFFE X.509-SVID over live mTLS

`SpiffeX509SvidVerifier` adds a receiver-side mTLS verifier for X.509-SVID client certificates. It creates a TLS server context that requires a client certificate and trusts only the operator-supplied SPIFFE X.509 bundle. TLS performs certificate-chain and validity checks during the handshake. After the handshake, `verify_ssl_object()` accepts only the live `SSLObject` created by that exact context, reads the peer certificate from the TLS session, and validates its SPIFFE URI SAN, trust domain, exact configured SPIFFE ID, validity interval, leaf CA bit, digital-signature key usage and TLS client-auth EKU. The returned `VerifiedSpiffeX509Svid` includes the parsed ID, certificate serial, validity window and SHA-256 fingerprint.

```python
from ada_ledger import SpiffeX509SvidVerifier

peer_verifier = SpiffeX509SvidVerifier(
    trust_bundle_pem=trusted_spiffe_x509_bundle_pem,
    trust_domain="example.org",
    expected_spiffe_id="spiffe://example.org/ns/prod/sa/adae-client",
)
server_tls = peer_verifier.create_server_context(
    certificate_chain_file="/run/tls/server-chain.pem",
    private_key_file="/run/tls/server-key.pem",
)

# In a TLS server callback with direct access to the accepted connection:
# peer = writer.get_extra_info("ssl_object")
# verified_peer = peer_verifier.verify_ssl_object(peer)
```

This does not treat `X-SPIFFE-ID`, `X-Forwarded-Client-Cert`, arbitrary ASGI scope fields, or other request metadata as proof. The production ADAE host now selects the pinned Anycorn TLS listener and consumes its server-generated ASGI TLS certificate-chain extension. It stores the verified peer in ASGI request state, alongside a host-derived transport connection identifier. A TLS context created elsewhere is intentionally rejected. The X.509 trust bundle and served HTTPS certificate are currently loaded at listener startup; replacing their files requires a controlled listener restart. Static file-based mTLS does not currently configure a CRL distribution source or OCSP responder, so it must not be described as CRL-revocation enforced. Setting ADAE_REQUIRE_SPIFFE_X509_CRL=true in static file mode is rejected at startup. CRL-enforced mTLS is supported by the SPIRE-managed rotating mode described below.

The execution gateway also now distinguishes a failure of the second workload-identity check from an uncertain downstream result. If identity changes or fails validation after the durable claim but before the adapter method begins, ADAE records a terminal `failed` outcome and does not call the adapter. Only exceptions raised after adapter invocation begins are recorded as `indeterminate`, because the external effect may already have happened.

### Supabase project bootstrap and migration history

The repository now contains a Supabase CLI project under `supabase/`. Its migration files are mirrored byte-for-byte from the reviewed schema baseline and source SQL migrations, using the exact version/name history currently recorded in the connected ADAE Supabase project. The bootstrap starts from the existing Supabase-managed `auth.users` table and roles; it does not create or replace Supabase system schemas.

The initial baseline and ordered ledger migrations create 32 ADAE public tables, 32 RLS policies and 37 functions. All ADAE tables have RLS enabled. The sequence/default-privilege hardening migration removes `anon` and `authenticated` access to three internal identity/audit sequences and revokes automatic grants for future `public` tables, sequences and functions. The local Supabase Data API config also sets `auto_expose_new_tables=false`. Two trigger functions introduced by execution enforcement now have pinned `search_path` values.

The local-only `scripts/verify_supabase_bootstrap.sh` refuses non-local database hosts and refuses a database that already contains public base tables. It installs the Auth role stubs, schema baseline and every source migration, then checks table/RLS/policy counts, SECURITY DEFINER search paths, client RPC/table/sequence privileges and default ACLs. CI runs this against a separate disposable PostgreSQL 17 database. Do not point this verifier at the hosted project.

Hosted connection configuration uses `SUPABASE_DB_URL` with a direct or session-pooler endpoint, port 5432 and `sslmode=verify-full`. Store the database password only in the hosting platform's secret manager; never commit the URL or password. The host performs schema/readiness checks but never applies migrations automatically. Use the checked-in Supabase CLI migration chain for controlled schema changes.

### Production ASGI mTLS transport

`ADAE_REQUIRE_MTLS=true` selects the pinned Anycorn 0.20.1 ASGI server instead of the default Uvicorn HTTP listener. The TLS server requires client certificates using `ADAE_MTLS_CA_FILE`; it serves its own HTTPS certificate/key from `ADAE_MTLS_SERVER_CERTFILE` and `ADAE_MTLS_SERVER_KEYFILE`. ADAE independently validates the peer certificate chain against the same pinned SPIFFE bundle using the cryptography X.509 path verifier, then checks the SPIFFE URI SAN against the exact comma-separated allowlist in `ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS` and trust domain in `ADAE_TRANSPORT_TRUST_DOMAIN`. The resulting `VerifiedSpiffeX509Svid` is stored in the trusted ASGI request `scope['state']['adae_verified_transport_peer']` before the MCP app is invoked.

For SPIRE-managed inbound server identity, set `ADAE_SPIFFE_X509_SVID_ID` and `ADAE_MTLS_SERVER_NAME` with `ADAE_REQUIRE_MTLS=true`. This selects the SNI router mode and does not require static server certificate/key/CA file settings. The host retrieves its own server X.509-SVID and trust bundle through the existing Workload API client, then switches new handshakes to complete, validated TLS contexts as Workload API snapshots change. `ADAE_MTLS_SERVER_NAME` is matched against the SVID DNS SAN and the TLS ClientHello SNI. The per-request peer verifier uses the current trust snapshot and CRLs even for already-open connections. Configure `ADAE_REQUIRE_SPIFFE_X509_CRL=true` to require current CRLs for the server certificate and peer chains; missing, inconsistent, expired or invalid CRLs fail closed. Leave false only when the customer trust policy explicitly accepts the absence of CRLs. The SVID and bundle Workload API streams must agree on their complete CRL snapshots.

The listener supports CA overlap: publish old+new roots, rotate the server SVID and client workloads, then prune the old root. It will not roll back to a prior server certificate if the current bundle no longer trusts that certificate. See [the SPIFFE X.509 TLS rotation runbook](spiffe-x509-tls-rotation-v1.md) for the rollout sequence and failure semantics.

For a disposable SPIRE test environment, `scripts/check_live_spire_tls_rotation.py` exercises the actual Anycorn listener from the configured Workload API socket. It requires `ADAE_SPIFFE_WORKLOAD_API_SOCKET`, `ADAE_SPIFFE_X509_SVID_ID` and `ADAE_MTLS_SERVER_NAME`; it uses a side-effect-free ASGI endpoint and emits no token or private-key material.

Anycorn 0.20.1 emits the ASGI TLS extension's server-generated certificate chain but omits its `spec_version` field; the adapter accepts only that pinned server's recognizable TLS metadata shape and still requires a non-empty PEM peer chain. It does not read identity headers or forwarded client-certificate fields. The host's origin edge-secret check remains a separate control. When CRLs are present or required, the SNI router and each TLS generation load the CA+CRL PEM store through OpenSSL's cafile path and enable chain-wide CRL checks at handshake. The peer verifier also checks the current full CRL snapshot before application admission. Configure the TLS listener directly at the customer-controlled ingress or use an explicitly isolated private origin; do not put an untrusted TLS-terminating proxy in front of this listener.

Required mTLS environment variables:

- `ADAE_REQUIRE_MTLS=true`
- `ADAE_MTLS_SERVER_CERTFILE`, `ADAE_MTLS_SERVER_KEYFILE`, `ADAE_MTLS_CA_FILE`
- `ADAE_TRANSPORT_TRUST_DOMAIN`, `ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS`

Private key files must be regular files and not group/world accessible. Certificate and trust-bundle files must be regular files and not group/world writable. The host rejects symlinked or oversized identity files. A deployment must mount these files from its secret/workload-identity manager. Automatic hot reload of the X.509 trust bundle and the served HTTPS certificate is not implemented; changes require a controlled listener restart.

### Cross-layer binding and live SPIRE Workload API

When `ADAE_REQUIRE_CROSS_LAYER_BINDING=true`, the host also requires `ADAE_REQUIRE_MTLS=true`, a live Workload API UDS, root delegation keys and a server-owned relay-policy file. The host rejects startup if the relay-policy peer set is not covered by the TLS workload allowlist or if the configured SPIFFE trust domains do not match.

The MCP authorization and revocation tools bind the host-verified TLS peer, a separately signed JWT-SVID, the OAuth `AccessToken.subject`, and the terminal delegatee in the signed ADAE delegation chain. The JWT-SVID is provided as a single `X-SPIFFE-JWT-SVID` credential header but is always cryptographically verified against the current JWT trust bundle from SPIRE; `X-SPIFFE-ID` is ignored. The signed subject must match the TLS certificate's SPIFFE URI SAN and its audience must exactly match `ADAE_TRANSPORT_SVID_AUDIENCE`. A trusted relay-policy entry must authorize the peer workload to represent that OAuth subject.

`adae_authorize_action` records the binding evidence in the durable receipt. `adae_check_revocation` revalidates the supplied delegation chain against the same transport/application identity binding. `adae_execute_action` revalidates the live peer/JWT-SVID/OAuth principal on the execution request, then the execution gateway checks it against the stored receipt evidence before any adapter call. The PostgreSQL authorization backend independently rejects direct calls that omit or mismatch cross-layer proof.

The optional `spire` extra includes `grpcio==1.86.0` and `protobuf>=7.35.1,<8`. The client connects to the local `ADAE_SPIFFE_WORKLOAD_API_SOCKET`, calls `FetchJWTSVID` for the configured ADAE executor SPIFFE ID/audience, and subscribes to `FetchJWTBundles`. Each stream message replaces the full JWT trust-bundle snapshot atomically; keys are not merged. A missing/stale bundle fails closed after 30 seconds by default. Stream reconnect uses bounded exponential backoff. See [the cross-layer identity and Workload API guide](cross-layer-identity-and-spire-workload-api-v1.md) for the exact environment variables and policy-file formats.

### PostgreSQL: startup preflight, not migration automation

`PostgresLedger.assert_runtime_schema_ready()` checks:

- PostgreSQL 15 or newer;
- active TLS on the actual pool connection when TLS is required;
- the root trust, principal policy, legacy and monotonic revocation, consumer registry, accepted action, receipt context, execution attempt, and execution event relations;
- the authorization, claim and completion RPC functions.

The default production configuration requires `sslmode=verify-full`; configure the database's trusted CA chain (for example, the managed database CA certificate) in the libpq runtime. The code checks both the URL mode and the connection's `pg_stat_ssl` state. Plaintext is permitted only for explicit localhost test configurations with `ADAE_ALLOW_INSECURE_LOCALHOST=true` and `ADAE_REQUIRE_DATABASE_TLS=false`. It is not an option for remote database hosts.

The preflight does not run SQL migrations. There are two supported database paths:

- **Existing ADAE project:** use the project's migration history. Apply outstanding migrations in order, up through `202611300006_execution_enforcement_v1.sql`; never replay the clean-install baseline over an existing database.
- **New clean Supabase install:** use the checked-in versioned `supabase/migrations/` sequence. It starts with the reviewed schema baseline and mirrors the ordered migration history recorded by the connected ADAE Supabase project. The full chain is verified on a clean disposable PostgreSQL 17 database by `scripts/verify_supabase_bootstrap.sh`.

The additional `20261130180033_ada_trust_anchor_challenge_deny_policy_v1.sql` is an idempotent challenge-row policy hardening migration; the current clean-install snapshot already includes the deny policy. Apply it where the project's migration history or schema review shows it is needed. The customer must confirm migration state, tenant RLS and service-role grants in staging before starting the host runtime.

## Configuration

`ProductionHostConfig.from_env()` reads the following variables. The database URL is marked `repr=False` and should be injected from a secret manager or workload credential provider, never committed to source control or printed in logs.

| Variable | Required | Purpose |
|---|---:|---|
| `ADAE_DATABASE_URL` | Yes | PostgreSQL URL; production uses `sslmode=verify-full` |
| `ADAE_OIDC_ISSUER_URL` | Yes | Exact token issuer |
| `ADAE_OIDC_JWKS_URL` | Yes | Fixed HTTPS JWKS endpoint; not discovered from the token |
| `ADAE_RESOURCE_SERVER_URL` | Yes | Exact MCP resource URL and expected `aud` |
| `ADAE_AUTHORIZATION_SERVER_URL` | No | Protected-resource metadata issuer; defaults to OIDC issuer |
| `ADAE_EXECUTOR_TRUST_DOMAIN` | Yes | Lowercase SPIFFE trust domain |
| `ADAE_EXECUTOR_SPIFFE_ID` | Yes | Full executor service identity, e.g. `spiffe://example.org/ns/prod/sa/adae-gateway` |
| `ADAE_EXECUTOR_SVID_AUDIENCE` | Yes | Exact service audience for the execution/revocation workload |
| `ADAE_SPIFFE_WORKLOAD_API_SOCKET` | SPIRE mode | Absolute SPIRE Workload API Unix socket |
| `ADAE_SPIFFE_X509_SVID_ID` | SPIRE mTLS mode | Exact inbound TLS server workload SPIFFE ID; enables SNI context rotation |
| `ADAE_MTLS_SERVER_NAME` | SPIRE mTLS mode | Exact DNS SNI name; must be present in server SVID DNS SAN |
| `ADAE_TRANSPORT_TRUST_DOMAIN` | mTLS mode | SPIFFE trust domain for server and peer workloads |
| `ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS` | mTLS mode | Explicit comma-separated inbound client workload allowlist |
| `ADAE_REQUIRE_SPIFFE_X509_CRL` | No | Default false; true requires current, signed CRLs for the server and peer certificate chains |
| `ADAE_SPIFFE_X509_CRL_STATE_FILE` | No | Protected POSIX state file for CRL-number anti-rollback across restarts; owner-only files and a service-owned, non-writable parent directory are required |
| ADAE_SPIFFE_X509_CRL_STATE_DATABASE_URL | No | Shared PostgreSQL CRL-number high-water store for multiple hosts; requires the reviewed migration, guarded function grants and sslmode=verify-full; cannot be combined with the file setting |
| `ADAE_SPIFFE_X509_CRL_FILE` | No | Optional additive PEM CRL bundle for SPIRE-managed X.509 rotation when Workload API responses do not supply CRLs; must be an absolute path to a protected PEM file |
| `ADAE_TENANT_CLAIM` | No | Tenant UUID claim; defaults to `tenant_id` |
| `ADAE_CLIENT_ID_CLAIM` | No | OAuth client claim; defaults to `client_id` |
| `ADAE_SCOPE_CLAIM` | No | Scope claim; defaults to `scope` (with `scp` fallback) |
| `ADAE_OIDC_ALGORITHMS` | No | Comma-separated asymmetric allowlist; defaults to `RS256,ES256` |
| `ADAE_DB_POOL_MIN` | No | Pool minimum; defaults to 2 |
| `ADAE_DB_POOL_MAX` | No | Pool maximum; defaults to 20 |
| `ADAE_REVOCATION_MAX_CACHE_AGE_SECONDS` | No | Freshness limit; defaults to 5, maximum 30 |
| `ADAE_REQUIRE_DATABASE_TLS` | No | Defaults to true |
| `ADAE_ALLOW_INSECURE_LOCALHOST` | No | Defaults to false; development only |

Example production configuration (use a real database hostname, CA trust chain, IdP URLs and SPIFFE ID from the customer's environment):

```bash
export ADAE_DATABASE_URL='postgresql://adae_runtime@db.example.net:5432/adae?sslmode=verify-full&sslrootcert=/etc/ssl/certs/customer-db-ca.pem'
export ADAE_OIDC_ISSUER_URL='https://identity.example.net/'
export ADAE_OIDC_JWKS_URL='https://identity.example.net/.well-known/jwks.json'
export ADAE_RESOURCE_SERVER_URL='https://adae.example.net/mcp'
export ADAE_AUTHORIZATION_SERVER_URL='https://identity.example.net/'
export ADAE_EXECUTOR_TRUST_DOMAIN='example.net'
export ADAE_EXECUTOR_SPIFFE_ID='spiffe://example.net/ns/prod/sa/adae-gateway'
export ADAE_EXECUTOR_SVID_AUDIENCE='adae://execution-gateway'
```

A database password is intentionally not shown. Prefer a platform credential injection mechanism and rotate it; do not include credentials in container images, logs or examples.

### AWS RDS IAM database authentication

For RDS PostgreSQL, the optional `aws-rds` extra provides `RdsIamDatabasePasswordProvider`. It uses the process's AWS SDK credential chain (prefer an ECS task role, EKS workload identity/IRSA, or EC2 instance profile), signs a token for the exact RDS endpoint and database username, and supplies a newly generated token to Psycopg for every new pool connection. The database URL must contain the exact `*.rds.amazonaws.com` endpoint, omit any static password, and set `sslmode=verify-full`; custom DNS aliases are rejected. Enable IAM database authentication on the RDS instance/cluster and grant the corresponding database user the `rds_iam` role. AWS IAM tokens are valid for 15 minutes, so ADAE does not cache the token in the pool configuration. See the [Boto3 `generate_db_auth_token` API](https://docs.aws.amazon.com/boto3/latest/reference/services/rds/client/generate_db_auth_token.html) and [RDS IAM DB authentication guide](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.Connecting.html).

```bash
pip install '.[mcp,aws-rds]'
```

```python
from ada_ledger.aws_rds import RdsIamDatabasePasswordProvider

rds_password_provider = RdsIamDatabasePasswordProvider.from_database_url(
    config.database_url,
    region="us-west-2",
)
receipt_signer = KmsEd25519Signer(os.environ["ADAE_RECEIPT_SIGNING_KMS_KEY_ID"])
runtime = await create_production_runtime(
    attestation=host_attestation,
    config=config,
    svid_provider=svid_provider,
    adapters=customer_adapters,
    database_password_provider=rds_password_provider,
    receipt_signer=receipt_signer,
)
```

This provider only mints connection tokens. The host still configures IAM permissions, database IAM authentication, `rds_iam` grants, VPC/security groups, CA trust and backup/recovery. The local tests use a mock RDS client; no live AWS credential or database connection was used.

## Runtime composition

The host supplies a projected SVID source and real customer adapters. The example below illustrates composition; it is not an instruction to use a production payment adapter without its own controls.

```python
import os

from ada_ledger.aws_kms import KmsEd25519Signer
from ada_ledger.host_runtime import (
    FileSpiffeJwtSvidSource,
    ProductionHostConfig,
    RefreshingSpiffeJwtSvidProvider,
    create_production_runtime,
)

config = ProductionHostConfig.from_env()
source = FileSpiffeJwtSvidSource(
    token_path="/run/customer-spiffe/adae.jwt",
    bundle_path="/run/customer-spiffe/bundle.json",
)
svid_provider = RefreshingSpiffeJwtSvidProvider(
    source=source,
    trust_domain=config.executor_trust_domain,
    expected_spiffe_id=config.executor_spiffe_id,
    audience=config.executor_svid_audience,
)

# Implement these adapters inside the customer host. Their idempotency key must
# be passed through to the downstream service and persisted by that service.
customer_adapters = [customer_payment_adapter, customer_cloud_adapter]

# Receipt signatures are long-lived customer evidence. Inject a stable
# Ed25519 signer backed by KMS or an equivalent managed signing service.
receipt_signer = KmsEd25519Signer(os.environ["ADAE_RECEIPT_SIGNING_KMS_KEY_ID"])
runtime = await create_production_runtime(
    attestation=host_attestation,
    config=config,
    svid_provider=svid_provider,
    adapters=customer_adapters,
    receipt_signer=receipt_signer,
)

# Keep the runtime alive for the entire serving lifetime.
import uvicorn
try:
    await uvicorn.Server(uvicorn.Config(runtime.app, host="0.0.0.0", port=8080)).serve()
finally:
    await runtime.close()
```

In an ASGI server, create the runtime once inside the application lifespan, expose `runtime.app` through the host's process manager, and close it on shutdown. Configure HTTPS termination, trusted proxy handling, request size/time limits, process health checks, network policies, and service supervision outside this library. Do not run the runtime factory for every request.

`create_production_runtime` refuses the included in-memory payment/cloud simulators, requires at least one explicitly allowlisted customer adapter, opens the ledger, verifies migration readiness, verifies the initial SVID, creates the OIDC verifier, and composes the MCP server. If any check fails it closes the opened connection pool and fails startup. It never changes database schema or provisions AWS resources.

## Customer adapter requirements

Each adapter has an exact `action_name`, an explicit `audiences` allowlist, and an async `execute` method compatible with `ExecutionAdapter`. The gateway supplies the action/resource and canonical parameter object from the durable receipt, the amount/currency, and a stable ADAE idempotency key. A customer adapter must:

1. Accept only the exact action and audience intended by the receipt; validate resource identifiers and all parameter schemas again at the customer boundary.
2. Pass the stable idempotency key to a downstream API that durably deduplicates requests. Do not generate a new key for retries.
3. Use least-privilege credentials bound to the customer tenant and permitted resource; never accept credentials or arbitrary endpoint URLs from action parameters.
4. Enforce customer-side transaction limits, approvals, allowlists, payment controls, and cloud change windows independently of agent policy.
5. Return a bounded, non-secret result object; do not return tokens, API keys, private fields, payment credentials or raw provider exception text.
6. Treat timeout, process crash, database failure after invocation, `claimed`, and `indeterminate` as reconciliation work. Never auto-replay an uncertain non-idempotent side effect.

The local reference executors remain test fixtures. This runtime rejects them by type so a demo cannot accidentally become a production payment/cloud connector.

## Staging and rollout checklist

- [ ] Configure OIDC issuer, JWKS, tenant UUID/client/scope claims and resource audience; test issuer, audience, expiry and revoked signing keys.
- [ ] Provision a dedicated ADAE workload identity in the customer's SPIFFE trust domain and an audience-specific JWT-SVID; authenticate the trust bundle distribution path.
- [ ] Mount the local SPIRE Workload API UDS with least-privilege access; configure `ADAE_REQUIRE_CROSS_LAYER_BINDING=true`, root keys and relay policy files with mode `0600`.
- [ ] Confirm the SPIRE Workload API returns fresh JWT bundles and audience-bound JWT-SVIDs for the ADAE executor; test key rotation, stale-stream fail-closed behavior and workload restart.
- [ ] For an existing project, apply outstanding migrations through 006 in its migration history; for a new clean Supabase install, apply the checked-in ordered `supabase/migrations/` chain. Verify tenant RLS and service-role grants independently.
- [ ] Connect with `sslmode=verify-full` and the managed database CA; confirm the runtime preflight reports TLS active and every required object present.
- [ ] Register tenant root-authority keys, administrator/principal policy, revocation consumer keys and current acknowledgement watermarks.
- [ ] Implement customer-owned idempotent adapters and test their failure/timeout reconciliation against a sandbox service.
- [ ] Run the live revocation drill in staging and verify a revoked delegation cannot cross the next execution claim.
- [ ] Export evidence and verify it offline; archive hashes and the independent verifier output.
- [ ] Complete threat modeling, code review, penetration testing, operational runbooks, backup/restore tests and explicit customer approval before enabling live side effects.

## Current boundary

The repository now provides the OIDC verifier, refreshable SPIFFE provider contract, file projection source, SPIFFE Workload API gRPC client, TLS peer verification, cross-layer MCP enforcement, startup schema/TLS checks, host composition function, reference adapters, and tests using local fixture identities/ledgers. No running customer SPIRE agent, customer IdP, RDS instance, payment provider or cloud API is connected by this code change. A successful local test or hosted CI run is not a production deployment or security certification.

## Durable receipt signing and connection-level revocation (ADAE 0.21)

ADAE 0.21 requires the deployment host to inject a durable Ed25519 receipt signer into `create_production_runtime`. The runtime does not generate an ephemeral key. The signer must expose `algorithm="EdDSA"`, a stable `kid`, `sign`, `verify`, and `public_jwk`; the public JWK must identify the same `kid` and use `OKP` / `Ed25519`. The optional `aws-kms` extra supplies `KmsEd25519Signer`; it validates an enabled `ECC_NIST_EDWARDS25519` `SIGN_VERIFY` key and keeps the private key in AWS KMS. Other customer-managed signing services can implement the same interface.

The serving host can additionally enable connection-level revocation enforcement:

```text
ADAE_REQUIRE_MTLS=true
ADAE_REQUIRE_CONNECTION_REVOCATION_GUARD=true
# Optional: require a current `adae-revocation-epoch` header on each HTTP request.
ADAE_REQUIRE_REVOCATION_EPOCH_HEADER=false
```

This mode requires an active tenant mapping for the verified SPIFFE trust domain in `ada_tenant_trust_domains`. The guard obtains peer identity only from the host's cryptographically verified TLS state; it never trusts identity headers. Each HTTP request (including subsequent requests on HTTP/1.1 keep-alive or HTTP/2 connections) queries durable revocation state and requires a certificate-bound bearer token (`cnf.x5t#S256`) matching the verified peer certificate. The bundled Anycorn listener keeps revocation state for each TLS socket, so a closed connection's state cannot carry over to a new socket. Other server adapters can provide an `adae.connection_state` ASGI extension containing one `ConnectionState` instance per socket, shared across streams and released when the socket closes. With that state and an `adae.close_connection` callback, the revocation consumer can call `ManagedRuntimeASGI.on_revocation(subject_digests)` to close matching idle sockets. A callback alone can still close a socket when its request is denied. Servers without those hooks check durable revocation on each request; in-flight stream termination requires testing against the target server.

The connection guard is opt-in to preserve existing 0.20 customer-host behavior. The database acceptance and execution RPCs always re-check the delegation and revocation epoch independently; enabling this host middleware does not replace those controls.

See [X.509 CRL validation and anti-rollback](x509-crl-validation-v1.md) for signer checks, Workload API snapshot handling, TLS enforcement, local state-store deployment, and limitations.

## Counter ownership for a shared database

Set `ADAE_TENANT_COUNT_SCOPES` to a JSON object mapping each tenant ID to its
nonempty array of exact audience names. For example, a single owner of two
audiences can use the following value.

```json
{"00000000-0000-0000-0000-000000000001":["payments-api","ledger-api"]}
```

The host validates the mapping at startup. Empty maps, repeated keys, overlapping
audiences and malformed settings fail startup. Requests for unlisted tenants or
roots outside their scope are denied. The omission default permits only a
single distinct audience and assumes one owner. Use an explicit mapping when
serving multiple tenants. This setting applies to the Python acceptance path.

All replicas must share the same authoritative database and mapping. This is
an operator assertion. It cannot discover another deployment with a conflicting
claim. Before changing owners, stop admissions for affected grants, drain
in-flight requests, preserve accepted totals and replay state, retire the old
writer, and check continuity before resuming. Keep admissions closed whenever
exclusive ownership cannot be established.
