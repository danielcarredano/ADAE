# ADAE MCP integration v1

ADAE exposes an optional MCP resource-server adapter using the official Model Context Protocol Python SDK v2. The adapter is intended for Streamable HTTP deployments. It publishes Protected Resource Metadata and requires OAuth bearer-token verification before MCP requests reach tool handlers.

## What this adapter provides

`adae_ledger.mcp_server.create_adae_mcp_server` creates an MCP server with two tools:

- `adae_authorize_action` sends one exact action request to a host-supplied ADAE authorization backend.
- `adae_check_revocation` checks the complete supplied delegation chain through that backend.

The adapter derives `tenant_id` from a verified token claim and the caller `subject` from the verified token subject. Neither value is accepted as a tool argument. The MCP caller also cannot supply trust roots, policy overrides, executor identities, or database credentials. The complete delegation chain is size/depth bounded and digested before it is passed to the backend.

The Protected Resource Metadata advertises all supported OAuth scopes. The SDK HTTP middleware requires only the base `adae:connect` scope, while ADAE enforces the more privileged tool-specific scopes inside each handler. The scopes are:

- `adae:connect` — required by MCP's HTTP authorization layer for every request.
- `adae:authorize` — required by the action authorization tool.
- `adae:revocation:read` — required by the revocation status tool.

The authorization tool also accepts optional `amount_minor` and `currency` inputs. Amounts are integer minor units; positive amounts must use the exact currency in the signed delegation chain. The resulting decision includes the durable action receipt identifiers when the backend commits successfully.

The configured `resource_server_url` must match the URL clients use and the resource indicator returned by the token verifier. Production issuer and resource URLs must use HTTPS. Insecure HTTP is available only for explicitly enabled localhost development.

## Concrete PostgreSQL backend

`PostgresMcpAuthorizationBackend` is the production-oriented reference implementation for this contract. It reads tenant `ada_principal_policies` and active `root_authority` trust anchors, verifies the complete delegation chain, requires a fresh registered executor revocation consumer, checks both legacy and monotonic revocation records, and serializes the revoked-chain check and action reservation under the same tenant advisory lock. It also applies signed call/spend limits and stores an authorization evidence result. See `docs/enterprise-authorization-engine-v1.md` for exact schema assumptions, SVID requirements, host wiring, and remaining deployment boundaries.

## Backend contract

The adapter intentionally does not invent a local policy engine or treat signature validity as authorization. The deployment supplies an implementation of `McpAuthorizationBackend` that uses its tenant-scoped trust configuration and durable ADAE ledger.

For `authorize_action`, the backend must, in order:

1. Verify every signed delegation envelope against server-managed trust roots, including the exact parent-child key binding, audience, action, resource, scope attenuation, validity interval, and budgets.
2. Bind the requested tenant and subject to the verified authorization context. Do not trust any tenant, principal, executor, or policy identifier from the tool arguments.
3. Evaluate current tenant policy, action-specific constraints, limits, and any required dual-control approvals.
4. Check the durable revocation history and the current consumer's contiguous acknowledgement prefix. Stale, missing, inconsistent, or unknown revocation state must deny the action.
5. Linearize the action reservation through the tenant-scoped atomic ledger operation, including replay/nonce protection and exact current revocation epoch checks.
6. Return an `McpAuthorizationDecision` whose tenant, subject, action, resource, audience, delegation digest, and evidence digest bind to the exact request.

An `allowed=true` result is rejected by the adapter unless revocation is marked fresh, the acknowledged epoch equals the current epoch, and the result includes a durable `action_jti` and SHA-256 `action_digest` receipt. A malformed or unavailable backend returns an indeterminate, fail-closed result. A durable authorization receipt is a reservation/acceptance record; a general MCP response is not, by itself, proof that an external side effect has executed.

For `check_revocation`, the backend must verify the full chain and check all ancestor and descendant revocation conditions relevant to it. It must not check a caller-selected subset of delegation IDs. A backend response that says `clear` while `fresh=false` is surfaced as `unknown`.

## Host identity verifier

The host supplies the MCP SDK's `TokenVerifier`. It must verify tokens using the organization's chosen IdP (for example, OIDC JWT validation against a pinned issuer/JWKS or OAuth token introspection), and return an SDK `AccessToken` with:

- `subject` (or a `sub` claim),
- a verified `tenant_id` claim,
- `client_id`,
- granted `scopes`, and
- `resource` equal to the configured `resource_server_url`.

The server derives its DNS-rebinding `Host` and browser `Origin` allowlists from the configured public resource URL. It keeps the SDK DNS-rebinding defense enabled; deployments must route traffic using that exact host/origin or explicitly pass a reviewed `TransportSecuritySettings` override.

The adapter does not issue tokens and does not own login or consent. Configure issuer/audience/resource, accepted signing algorithms, token expiry, key rotation, and tenant claim mapping in the host verifier. Never accept unsigned tokens, caller-provided identity headers, or a tenant identifier supplied by an LLM tool argument.

## Minimal host wiring

```python
from ada_ledger.mcp_server import create_adae_mcp_server

# `backend` implements McpAuthorizationBackend and connects to your
# tenant-scoped policy engine and ADAE PostgresLedger.
# `token_verifier` validates your IdP's OAuth bearer tokens and maps the
# verified `sub` and `tenant_id` claims into MCP AccessToken objects.
server = create_adae_mcp_server(
    backend=backend,
    token_verifier=token_verifier,
    issuer_url="https://identity.example.com/",
    resource_server_url="https://adae.example.com/mcp",
)

# Run only behind a production HTTPS ingress / TLS terminator.
server.run(transport="streamable-http", host="0.0.0.0", port=8000)
```

For an existing ASGI application, mount `server.streamable_http_app()` and expose the configured resource URL at the same public path. The MCP SDK generates RFC 9728 Protected Resource Metadata and an authentication challenge for unauthenticated HTTP requests.

**Do not use `stdio` as a substitute for the protected HTTP deployment.** MCP authorization headers exist only on HTTP transports. The adapter fails closed when there is no authenticated request context, including an unprotected in-memory or stdio context. Use the test harness only to unit-test handler behavior; it does not prove HTTP bearer-token enforcement.

## Operational boundaries

This package adds the MCP protocol adapter and its backend contract; it does not deploy an MCP endpoint, provision an identity provider, create customer tenants, register public trust anchors, configure DNS/TLS, or connect to a production database. No production service is started by importing the module. Deployments must add rate limits, request-size controls at ingress, audit log forwarding, metrics/alerts, key rotation, tenant provisioning, and independent security review.

The authorization tool returns a decision/reservation record. The protected application or tool executor must enforce the one-time decision at the side-effect boundary and preserve the same tenant/action/resource binding. Do not treat tool availability or a positive response from an unrelated policy cache as authorization.
