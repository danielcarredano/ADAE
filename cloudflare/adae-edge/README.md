# ADAE Cloudflare edge gateway

This Worker is an optional edge gate for a separately hosted ADAE Python MCP/ASGI service. It validates the Cloudflare Access JWT assertion (RS256 signature, exact team issuer, configured audience, expiry, and subject) before proxying `/mcp` and the exact OAuth metadata GET route `/.well-known/oauth-protected-resource/mcp` to a fixed HTTPS origin. Other paths are rejected. The customer's OIDC bearer token is preserved for ADAE's own authorization checks; the Access assertion is removed before forwarding. The Worker adds `X-ADAE-Edge-Authorization` using the private shared secret. The Python origin requires this header by default, so a direct request to its public Railway URL cannot bypass Cloudflare Access.

## Required Worker variables

- `CF_ACCESS_TEAM_DOMAIN`: exact `<team>.cloudflareaccess.com` hostname, without scheme.
- `CF_ACCESS_AUD`: the Access application's exact audience tag.
- `ADAE_ORIGIN`: fixed HTTPS origin for the ADAE service, with no path, credentials, query, or fragment.
- `ADAE_EDGE_SHARED_SECRET`: random secret of at least 32 ASCII characters; stored as a Cloudflare Worker secret and as `ADAE_EDGE_SHARED_SECRET` in the Python host.

Set `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, and `ADAE_ORIGIN` as Worker variables. Set `ADAE_EDGE_SHARED_SECRET` as a Worker **secret**, not a plain variable. Generate a random value of at least 32 bytes (for example, `openssl rand -hex 32`) and put the exact same value into the Python host as a Railway service secret. Do not commit tokens or customer secrets. Configure a Cloudflare Access application in front of this Worker and restrict it to approved customer identities. The Worker independently verifies the assertion. It fails closed if its origin shared secret is missing, replaces any caller-supplied edge-authorization header, and forwards the private secret only to the configured HTTPS origin.

`/health/live` is an edge-process liveness response only; it does not prove the ADAE origin or database is ready. The MCP service remains responsible for OIDC authorization, tenant isolation, SPIFFE workload identity, revocation freshness, and execution policy. Access authentication is not a substitute for ADAE's own token verifier.

The proxy streams MCP request bodies and does not cache traffic. It limits declared MCP POST content length to 1 MiB, permits only GET on the metadata route, rejects other paths/methods, and does not follow origin redirects. Configure Cloudflare rate limiting/WAF rules separately. The origin should only accept traffic from the Worker/Cloudflare path and must not be directly exposed to untrusted clients.

## Local test

```bash
node --test worker.test.mjs
```

This directory contains source and tests only. It does not create a Worker, Access application, DNS record, secret, or paid resource.
