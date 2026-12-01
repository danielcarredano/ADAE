# ADAE 0.18.0 — Supabase and Cloudflare hosting profile

## Decision

ADAE no longer requires AWS. The recommended no-AWS hosting profile is:

- **Supabase Postgres** for the durable authorization, revocation, execution-attempt, receipt, and audit ledger.
- **Cloudflare Workers + Access + WAF/rate limiting** as the public edge gate for the MCP HTTP endpoint.
- **A separate Python ASGI host** for the ADAE MCP server and execution gateway. Cloudflare Worker code is not a replacement for this Python runtime.
- **Supabase Auth or another customer OIDC provider** may authenticate users/clients, but ADAE continues to validate its own issuer, audience, tenant, client, scopes, delegation evidence, workload SVID, and revocation state.

The Worker is optional defense in depth. It does not grant execution authority and is not trusted as the source of tenant identity.

## Supabase database connection

For the persistent Python MCP service, use either:

1. Supabase direct Postgres endpoint on port 5432, where the host network supports IPv6; or
2. Supavisor shared pooler **session mode** on port 5432, when the host is IPv4-only.

Do not use transaction pooler port 6543 for this persistent service profile. ADAE uses a bounded Psycopg connection pool and durable transaction boundaries. Supabase documents transaction mode for temporary/serverless connections and warns that transaction mode does not support prepared statements; ADAE's PostgreSQL adapter disables prepared statements already, but session mode remains the simpler fit for this long-lived MCP process.

Set the database URL as a deployment secret:

```bash
SUPABASE_DB_URL='postgresql://postgres:<password>@db.<project-ref>.supabase.co:5432/postgres?sslmode=verify-full'
ADAE_DB_POOL_MIN=2
ADAE_DB_POOL_MAX=12
```

For IPv4-only runtime hosting, use the exact Supavisor session-mode connection string shown in the Supabase project's Connect panel, with port 5432 and `sslmode=verify-full`. Never paste the password into source control, logs, or a public client. The `SupabasePostgresConfig` validator rejects non-Supabase hosts, non-verified TLS, missing passwords, and transaction-pooler port 6543. The production host accepts `SUPABASE_DB_URL` as the database URL.

The existing ADAE migrations remain PostgreSQL migrations; no Supabase-specific schema fork is needed. Apply migrations only to a newly provisioned or explicitly approved ADAE database after backup and schema review. This code milestone does not touch any connected Supabase project or run migrations.

## Identity and authorization

Configure `ADAE_OIDC_ISSUER_URL`, `ADAE_OIDC_JWKS_URL`, `ADAE_RESOURCE_SERVER_URL`, `ADAE_EXECUTOR_TRUST_DOMAIN`, `ADAE_EXECUTOR_SPIFFE_ID`, and `ADAE_EXECUTOR_SVID_AUDIENCE` as deployment secrets/configuration. Use Supabase Auth only if it is the selected issuer for the client identity token. The existing verifier expects explicit tenant, client and scope claims; confirm the exact claim mapping in a test IdP before onboarding a customer. Supabase user metadata is user-editable and must never be used for authorization. If app metadata is used, token claims may be stale until refresh; keep sensitive ADAE policy and trust anchors in the server-side ledger.

## Cloudflare edge gateway

The source under `cloudflare/adae-edge/` validates Cloudflare Access JWT assertions independently using RS256/JWKS, exact team issuer, exact Access audience, subject and expiry. It proxies only `/mcp` to a fixed HTTPS origin, preserves the customer's OIDC bearer token for ADAE's own verifier, strips the Access assertion before forwarding, and does not cache MCP traffic.

Configure these Worker variables after creating an Access application:

- `CF_ACCESS_TEAM_DOMAIN`
- `CF_ACCESS_AUD`
- `ADAE_ORIGIN`

Restrict the Access application to approved customer identities. Configure WAF and rate limits on the MCP route. Keep the Python origin private or restrict it to Cloudflare-origin traffic; a public bypass to the origin would bypass the edge gate. The Worker `/health/live` route reports only Worker liveness, not origin or database readiness.

## What remains deployment-specific

The Python service still needs a host capable of running Python 3.11+ and the MCP SDK, a trusted SPIRE JWT-SVID source, customer-approved execution adapters, secrets, and a private network path to Supabase. A Cloudflare Worker does not run this Python ASGI service. No hosting platform, Supabase project, Cloudflare Worker, Access application, DNS record, secret, or customer integration was created in this code-only milestone.

## Verification

- Python config tests validate Supabase direct and session-pooler endpoints and reject transaction mode or insecure URLs.
- Node tests verify missing Access assertions are rejected, a signed Access assertion is verified before proxying, the customer OIDC token is preserved, and an insecure origin is rejected.

See Supabase's current [Postgres connection guide](https://supabase.com/docs/guides/database/connecting-to-postgres) and [SSL enforcement guide](https://supabase.com/docs/guides/platform/ssl-enforcement).
