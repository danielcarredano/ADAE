# ADAE cross-layer identity and SPIRE Workload API — v1

## Security objective

For protected MCP operations, ADAE binds four separately verified facts:

1. **Transport workload** — the SPIFFE ID extracted from the client certificate chain presented on the live TLS connection and independently checked against the configured X.509 trust bundle.
2. **Workload credential** — a compact JWT-SVID supplied as the `X-SPIFFE-JWT-SVID` credential and verified against a fresh JWT trust bundle from the local SPIFFE Workload API.
3. **Application caller** — the OAuth `AccessToken.subject` returned by the MCP authentication middleware after its normal issuer, audience, signature, expiry, tenant and scope checks.
4. **Delegated application authority** — the signed ADAE delegation chain, verified from server-managed Ed25519 root keys, attenuated parent-to-child, and terminating at the exact OAuth subject.

The JWT-SVID header is an untrusted credential input, not a transport identity assertion. A caller-supplied `X-SPIFFE-ID` or forwarded client-certificate header is never used. The JWT-SVID subject must exactly equal the SPIFFE URI SAN from the host-verified client certificate. Its audience must be the exact configured transport-service audience. A server-owned relay policy must explicitly allow that transport SPIFFE ID to relay the OAuth subject. The terminal delegation principal must equal the OAuth subject and authorize the exact action/resource/audience.

## Enforcement points

- `adae_authorize_action` verifies the full cross-layer binding before calling the PostgreSQL authorization backend.
- `adae_check_revocation` verifies the TLS peer, JWT-SVID, OAuth subject and complete supplied delegation chain before checking revocation.
- `adae_execute_action` re-verifies the live TLS peer/JWT-SVID/OAuth subject at execution time. The gateway then compares the fresh identity against the cross-layer identity and delegation binding stored in the durable authorization receipt before any adapter is invoked.
- The PostgreSQL authorization backend has its own `require_cross_layer_binding` gate, independent of the MCP handler. It validates subject/peer/relay-policy/chain/action/resource/audience consistency before writing authorization evidence.
- Missing, stale, malformed, mismatched or unavailable identity material is fail-closed. Adapter calls do not begin when the receipt or live identity binding fails.

The receipt's verification JSON stores the peer SPIFFE ID, application principal, JWT-SVID metadata, relay policy identifier/version and digests for both identity and delegation binding. The receipt's overall verification digest includes these fields. Execution re-checks the stored peer, principal, chain digest and relay policy version against the freshly verified identity from the current MCP request.

## SPIFFE Workload API client

`ada_ledger.spiffe_workload_api.SpiffeWorkloadApiClient` speaks the upstream SPIFFE Workload API gRPC service over a Unix-domain socket using the generated API definitions from `proto/spiffe/workloadapi.proto`.

- It calls `FetchJWTSVID` with the configured workload SPIFFE ID and exact audience.
- It subscribes to `FetchJWTBundles` and accepts complete trust-bundle snapshots. Every new response replaces the previous bundle atomically; key sets are not merged.
- It validates the response shape and trust-domain map keys before accepting a snapshot.
- It tracks monotonic freshness. `get_bundle()` and `fetch()` fail closed when the latest snapshot exceeds the configured maximum age (30 seconds by default), including while the stream is reconnecting.
- Stream failures reconnect with bounded exponential backoff. The last known snapshot remains usable only until its freshness deadline.
- The client owns its gRPC channel and watcher task; `ProductionHostRuntime.close()` cancels the watcher and closes the channel.
- `RefreshingSpiffeJwtSvidProvider` requests a new executor JWT-SVID for each protected backend/execution operation and verifies it against the latest JWT bundle.

The generated stubs are kept under `src/ada_ledger/_spiffe_proto/`; `grpcio==1.86.0` and `protobuf>=7.35.1,<8` are an optional `spire` extra. The protobuf source file is the upstream SPIFFE Workload API schema, not a custom ADAE protocol.

## Host configuration

Set `ADAE_REQUIRE_MTLS=true` and `ADAE_REQUIRE_CROSS_LAYER_BINDING=true` together. The production host refuses cross-layer startup without the mTLS listener, without a trusted binding verifier, with mismatched trust domains, or if any server-side relay-policy peer is missing from the TLS certificate allowlist.

Required existing TLS settings:

```text
ADAE_REQUIRE_MTLS=true
ADAE_MTLS_SERVER_CERTFILE=/run/adae/tls/server-chain.pem
ADAE_MTLS_SERVER_KEYFILE=/run/adae/tls/server-key.pem
ADAE_MTLS_CA_FILE=/run/adae/spiffe/x509-bundle.pem
ADAE_TRANSPORT_TRUST_DOMAIN=example.org
ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS=spiffe://example.org/ns/prod/gateway,spiffe://example.org/ns/prod/worker
```

Additional cross-layer/SPIRE settings:

```text
ADAE_REQUIRE_CROSS_LAYER_BINDING=true
ADAE_SPIFFE_WORKLOAD_API_SOCKET=/run/spire/sockets/agent.sock
ADAE_TRANSPORT_SVID_AUDIENCE=adae://mcp-gateway
ADAE_CROSS_LAYER_ROOT_KEYS_FILE=/run/adae/policy/delegation-root-keys.json
ADAE_CROSS_LAYER_POLICY_FILE=/run/adae/policy/relay-policy.json
```

`ADAE_EXECUTOR_TRUST_DOMAIN`, `ADAE_EXECUTOR_SPIFFE_ID` and `ADAE_EXECUTOR_SVID_AUDIENCE` continue to identify the ADAE executor workload. The transport trust domain must match the executor trust domain for the configured single Workload API client.

Root-key file format:

```json
{
  "keys": {
    "root-key-1": {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "root-key-1",
      "x": "BASE64URL_PUBLIC_KEY"
    }
  }
}
```

Relay-policy file format:

```json
{
  "policy_id": "relay-policy-production",
  "policy_version": "2026-12-01.1",
  "expected_root_issuer": "org:example",
  "application_audience": "payments-api",
  "relay_policy": {
    "spiffe://example.org/ns/prod/gateway": ["agent:payments"]
  }
}
```

The root-key and policy files must be absolute paths, regular non-symlink files, no larger than 1 MiB, and not group/world accessible. They are read at host startup. Policy changes require a controlled restart/reload of the host and corresponding version increment.

The `X-SPIFFE-JWT-SVID` header must contain exactly one compact JWT-SVID value (up to 16 KiB). It is verified against the current local Workload API JWT bundle before any protected handler reaches the backend. The certificate and JWT-SVID subject must match exactly.

The Supabase `SUPABASE_DB_URL` remains a deployment secret and must use `sslmode=verify-full` with the direct endpoint or session pooler on port 5432. The runtime opens the database and checks readiness; it never applies migrations at startup.

## X.509 listener rotation

The optional SPIRE-backed mTLS listener now uses a certificate-less Anycorn SNI router and atomically switches new TLS handshakes to a complete immutable server-certificate and client-trust snapshot. It requires `ADAE_MTLS_SERVER_NAME` and verifies that exact DNS name against the server SVID DNS SAN, in addition to the exact SPIFFE URI SAN. The peer verifier used by the ASGI request gate reads the same current snapshot; a client on an already-open connection is denied on its next request if its trust root has been pruned or its certificate has been revoked. CA rollover uses explicit overlap (old+new roots), server SVID rotation, client migration, and old-root pruning. See [`spiffe-x509-tls-rotation-v1.md`](spiffe-x509-tls-rotation-v1.md).

A failed server SVID replacement is rolled back only when the last-known-good certificate remains valid, unrevoked and trusted by the *current* bundle. Otherwise the current listener snapshot is cleared and new handshakes fail closed. Static-file mTLS mode remains available as before.

- The X.509 client verifies a published CRL when present and can require one for both server and peer chains. The live SPIRE v1.16.0 smoke environment published no CRL, so live CRL event handling remains untested; synthetic signed-CRL and revocation tests cover the verifier path. OCSP is not implemented.
- Both Workload API profiles were tested against in-process gRPC fixtures and a disposable official SPIRE v1.16.0 server/agent over its real Unix socket. TLS rotation is tested with real local TLS handshakes and synthetic SPIFFE identities; no customer trust domain or production host has been connected.
- The root-key and relay-policy files are host-owned configuration; a central policy control plane, signed dynamic policy distribution and two-person policy approval remain future work.
- The production host and adapter integrations have not been deployed. No customer actions have been executed.
