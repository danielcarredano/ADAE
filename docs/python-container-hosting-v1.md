# ADAE 0.19.0 — Python container host

ADAE 0.19.0 adds a persistent Python ASGI host entrypoint and non-root Docker image. It runs the existing MCP server, forwards ASGI startup/shutdown into the MCP app's own lifespan, closes the database pool on shutdown, and exposes generic liveness/readiness endpoints.

This container is the application runtime. It is not a database, identity provider, SPIRE server, customer adapter, or infrastructure deployment. The repository does not contain customer payment/cloud credentials or a customer execution adapter.

## Host factory boundary

The host requires `ADAE_HOST_FACTORY=module:function`, where the deployment-owned function returns an ADAE `ProductionHostRuntime` (directly or awaitably). This deliberate boundary ensures that the IdP, SPIFFE source, trust-domain identity, tenant policy, and customer-owned execution adapters are selected by the deploying organization, not guessed by a generic container.

Example shape for the host module that the customer packages into the image:

```python
import os

from ada_ledger.host_runtime import (
    FileSpiffeJwtSvidSource,
    ProductionHostConfig,
    RefreshingSpiffeJwtSvidProvider,
    create_production_runtime,
)
from customer_adapters import build_customer_adapters


async def build_runtime():
    config = ProductionHostConfig.from_env()
    source = FileSpiffeJwtSvidSource(
        token_path=os.environ["ADAE_SVID_TOKEN_FILE"],
        bundle_path=os.environ["ADAE_SVID_BUNDLE_FILE"],
    )
    svid_provider = RefreshingSpiffeJwtSvidProvider(
        source=source,
        trust_domain=config.executor_trust_domain,
        expected_spiffe_id=config.executor_spiffe_id,
        audience=config.executor_svid_audience,
    )
    adapters = await build_customer_adapters()
    return await create_production_runtime(
        config=config,
        svid_provider=svid_provider,
        adapters=adapters,
    )
```

The `customer_host` module and `customer_adapters` package above are deployment-owned code. Package them into the image (for example, add their source to the Docker build context and install their dependencies) and set `ADAE_HOST_FACTORY=customer_host:build_runtime`. The host fails startup if the factory is missing, cannot be imported, or cannot construct a healthy runtime. Do not expose an untrusted agent-controlled module path.

## Required environment

Set the database URL and OIDC/SPIFFE settings documented in `docs/supabase-cloudflare-hosting-v1.md`. The recommended deployment environment also supplies:

- `ADAE_HOST_FACTORY`: trusted `module:function` host factory.
- `ADAE_EDGE_SHARED_SECRET`: random secret of at least 32 ASCII characters, shared only with the Cloudflare Worker; required by default for `/mcp`.
- `ADAE_REQUIRE_EDGE_AUTH`: defaults to `true`; set to `false` only for a deliberate direct-origin development/test deployment.
- `ADAE_REQUIRE_ARGUMENT_CONSTRAINTS`: defaults to `false` for legacy `adae-delegation/1` compatibility. Set to `true` to require a valid, signed `adae-argument-constraints/1` companion chain on every action authorization. Enable it only after all issuers and clients supply the companion chain; missing, malformed, non-attenuating, or argument-violating chains are denied before action reservation. See `docs/protocol-profile-adae-argument-constraints-v1.md`.

Generate a random 32-character-or-longer secret (for example, `openssl rand -hex 32`). Store the exact same value as a Cloudflare Worker secret and a Railway service secret. Do not commit it, add it as a Docker build argument, or bake it into the image.
- `ADAE_SVID_TOKEN_FILE` and `ADAE_SVID_BUNDLE_FILE`: protected projected identity material paths.
- `PORT`: injected by the hosting platform; defaults to 8080.
- `HOST`: defaults to 0.0.0.0.

Mount the SVID token read-only and restrict it to UID 10001 or the container's ADAE group. Use a trusted SPIRE sidecar/Workload API integration to refresh it; a static file is not a substitute for a live identity source.

## Health behavior

- `GET /health/live`: process liveness only; no database details.
- `GET /health/ready`: returns 200 only after the runtime starts and a live `SELECT 1` succeeds. Failures return a generic 503.
- All other HTTP requests are passed to the MCP app. Before successful startup, the host returns 503.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:7716ee1c91deeb6a164170b9748b71b18f2cb660e52d9ed78a2419334ae8e215 -->

The image runs `python -m ada_ledger.healthcheck` against its loopback listener. For plain HTTP it checks `http://127.0.0.1:$PORT/health/ready`.

When `ADAE_REQUIRE_MTLS=true`, mount a read-only CA bundle and a dedicated probe client certificate and key. Set `ADAE_HEALTH_CA_FILE`, `ADAE_HEALTH_CLIENT_CERT_FILE` and `ADAE_HEALTH_CLIENT_KEY_FILE` to their paths. Give only the host container user read access to the private key. Set `ADAE_HEALTH_SERVER_NAME` to the certificate's DNS name for static TLS. When `ADAE_MTLS_SERVER_NAME` is set, as it is for SPIRE rotation, the probe uses it for both SNI and hostname verification. Keep the mounted bundle and probe credentials current as certificates rotate. The probe connects only to loopback and requires a valid TLS connection and HTTP 200. Configure an equivalent authenticated HTTPS check if your orchestrator overrides the image's probe.

The MCP app's own ASGI lifespan receives both startup and shutdown events. The runtime's PostgreSQL pool closes during shutdown. Logs/access logs are disabled by default to avoid accidentally capturing MCP authorization headers or request bodies.

<!-- /coderabbit-ai-generated:v1 -->

## Build and run locally

```bash
docker build -t adae-host:0.19.0 .
docker run --rm -p 8080:8080 \
  -e ADAE_HOST_FACTORY=customer_host:build_runtime \
  -e ADAE_EDGE_SHARED_SECRET='<local-only-test-secret-at-least-32-bytes>' \
  --env-file .env.host \
  adae-host:0.19.0
```

Do not commit `.env.host`, database URLs, JWTs, SVIDs, trust bundles containing private material, or customer adapter credentials. Build the customer host module into the image; do not mount arbitrary writable code as an adapter.

## Railway deployment profile

Create a **new standalone ADAE project** and a persistent Python service from this Dockerfile. Do not use the existing AEGIS Command Infrastructure or Content Provenance Platform Railway projects. Configure the service to use the repository Dockerfile and set `/health/ready` as the deployment healthcheck path. Set all secrets as Railway service variables, never in the Git repository.

No Railway project/service, domain, deployment, volume, or billable resource is created by this code milestone. A staging deployment requires an ADAE-specific Supabase project, approved database connection settings and migrations, a customer-owned host factory, a trusted SPIFFE source, and explicit deployment approval.

## Security and operational boundaries

- The image runs as UID/GID 10001, uses a slim Python base, and carries no private credentials.
- No payment/cloud adapter ships in this image. The runtime still refuses reference simulators.
- Readiness does not prove downstream customer systems are healthy; it checks the ADAE Postgres dependency only.
- Configure WAF/rate limits and Cloudflare Access at the edge as a separate layer. ADAE still verifies the client's OIDC token and its own workload identity and authorization evidence.
- The Python host requires `X-ADAE-Edge-Authorization` by default. The Worker injects it from `ADAE_EDGE_SHARED_SECRET`; direct requests to the Railway origin without the secret receive 403. Keep the secret private and rotate it on both services together.
