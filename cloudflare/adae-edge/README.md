# ADAE Cloudflare edge gateway

This Worker is an optional edge gate for a separately hosted ADAE Python MCP/ASGI service. It validates the Cloudflare Access JWT assertion (RS256 signature, exact team issuer, configured audience, expiry, and subject) before proxying only `/mcp` to a fixed HTTPS origin. The customer's OIDC bearer token is preserved for ADAE's own authorization checks; the Access assertion is removed before forwarding.

## Required Worker variables

- `CF_ACCESS_TEAM_DOMAIN`: exact `<team>.cloudflareaccess.com` hostname, without scheme.
- `CF_ACCESS_AUD`: the Access application's exact audience tag.
- `ADAE_ORIGIN`: fixed HTTPS origin for the ADAE service, with no path, credentials, query, or fragment.

Set these as Worker secrets/vars in Cloudflare. Do not commit tokens or customer secrets. Configure a Cloudflare Access application in front of this Worker and restrict it to approved customer identities. The Worker independently verifies the assertion.

`/health/live` is an edge-process liveness response only; it does not prove the ADAE origin or database is ready. The MCP service remains responsible for OIDC authorization, tenant isolation, SPIFFE workload identity, revocation freshness, and execution policy. Access authentication is not a substitute for ADAE's own token verifier.

The proxy streams request bodies and does not cache MCP traffic. It limits declared POST content length to 1 MiB, rejects other paths/methods, and does not follow origin redirects. Configure Cloudflare rate limiting/WAF rules separately. The origin should only accept traffic from the Worker/Cloudflare path and must not be directly exposed to untrusted clients.

## Local test

```bash
node --test worker.test.mjs
```

This directory contains source and tests only. It does not create a Worker, Access application, DNS record, secret, or paid resource.
