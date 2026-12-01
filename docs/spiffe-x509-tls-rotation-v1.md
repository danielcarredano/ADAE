# SPIFFE X.509-SVID server and trust-bundle rotation — v1

## Scope

ADAE can now use the official SPIFFE Workload API X.509 streams to rotate the inbound mTLS server certificate and the peer-verification trust roots without restarting the Anycorn 0.20.1 listener. This path is opt-in; the existing static-file mTLS configuration remains available.

The rotation implementation is `src/ada_ledger/x509_tls_rotation.py` and is wired into `ManagedRuntimeASGI` and `ada_ledger.host.main()`.

## TLS listener design

Anycorn constructs one `SSLContext` for a listener and reuses it for accepted connections. Mutating certificate or CA files after startup does not update that in-memory context. ADAE therefore gives Anycorn a certificate-less SNI router context instead of a static certificate context.

For each new TLS handshake:

1. OpenSSL calls the router's server-name callback with the ClientHello SNI value.
2. The callback requires the exact configured DNS name (`ADAE_MTLS_SERVER_NAME`); absent or unrecognized SNI is rejected.
3. The callback reads one immutable `_TlsSnapshot` pointer. The snapshot contains a complete server SSLContext, the exact peer CA roots, the current X.509-SVID, and an independently validating client-peer verifier.
4. The callback switches that handshake to the snapshot's SSLContext. That context performs certificate path verification and `CERT_REQUIRED` mTLS; it contains the matching server SVID private key and trust roots from the same accepted Workload API generation.
5. Before an HTTP request reaches the MCP app, ADAE verifies the peer certificate chain and SPIFFE ID against the *current* snapshot again. A pre-existing TLS connection therefore cannot keep authorizing a client after its trust anchor has been removed or its certificate has been revoked.

The snapshot is published by one reference assignment after the complete candidate context and peer verifier have been built and validated. The listener socket is not rebound. New handshakes select the newest snapshot; an already-started handshake may finish on the complete prior snapshot, but request-level peer verification uses current trust and denies a peer that is no longer trusted.

The SNI callback does not use HTTP headers or forwarded identity values. The listener router requests a client certificate itself and retains a cumulative set of up to 64 CA roots only as TLS certificate-selection hints; each selected per-generation SSLContext verifies against the exact current roots, and the request-level verifier independently rechecks against exact current trust/CRL state. Historical roots are never used as authorization after they have been pruned. If the router's 64-root hint capacity is exhausted, the snapshot is cleared and a controlled listener restart is required. The configured DNS name must appear in the server SVID's DNS SAN and its SPIFFE URI SAN must exactly match `ADAE_SPIFFE_X509_SVID_ID`. The server SVID must be time-valid, have a matching private key, be non-CA, permit digital signatures and carry both `serverAuth` and `clientAuth` EKUs.

## Configuration

Set these variables for SPIRE-backed listener identity. Static `ADAE_MTLS_SERVER_CERTFILE`, `ADAE_MTLS_SERVER_KEYFILE`, and `ADAE_MTLS_CA_FILE` are not used in rotation mode.

```text
ADAE_REQUIRE_MTLS=true
ADAE_SPIFFE_WORKLOAD_API_SOCKET=/run/spire/sockets/agent.sock
ADAE_SPIFFE_X509_SVID_ID=spiffe://example.org/ns/prod/sa/adae-gateway
ADAE_MTLS_SERVER_NAME=adae.example.org
ADAE_TRANSPORT_TRUST_DOMAIN=example.org
ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS=spiffe://example.org/ns/prod/sa/gateway,spiffe://example.org/ns/prod/sa/worker
ADAE_REQUIRE_SPIFFE_X509_CRL=false
```

When cross-layer binding is required, continue to set `ADAE_REQUIRE_CROSS_LAYER_BINDING=true`, the JWT transport audience, root-delegation keys and server-owned relay policy as described in `cross-layer-identity-and-spire-workload-api-v1.md`. The server SVID SPIFFE ID and all allowed client identities must belong to the configured transport trust domain. The SVID must include `ADAE_MTLS_SERVER_NAME` as a DNS SAN.

The listener uses the same SPIRE Workload API UDS as the production runtime's X.509 client. That client streams `FetchX509SVID` and `FetchX509Bundles` independently. ADAE accepts a rotation only when the SVID-provided bundle and the `FetchX509Bundles` snapshot have identical trust-anchor fingerprints. Until both streams expose a matching generation, the listener is fail-closed for new handshakes and request authorization.

`ADAE_REQUIRE_SPIFFE_X509_CRL=true` requires suitable, current signed CRLs for the server SVID and each client certificate issuer. When false, an available CRL is still verified and enforced, but absence is accepted. Customer deployments must choose this policy deliberately. OCSP is not implemented.

## Safe CA rollover procedure

Use an overlapping trust-bundle sequence; do not jump directly from old CA to new CA while the listener still serves a certificate signed by the old CA.

1. Publish a trust-bundle snapshot containing both old and new CA roots.
2. Wait until the Workload API SVID and bundle streams expose the same overlapping roots; ADAE validates and publishes the new peer trust context.
3. Issue/rotate the server X.509-SVID under the new CA, with the configured SPIFFE URI SAN and DNS SAN. ADAE validates its key, chain, validity, EKU and CRL status, then atomically switches new handshakes to it.
4. Roll client workloads to certificates under the new CA. During this window, old and new peers are accepted only because both roots are explicitly present in the active bundle.
5. Remove the old CA from SPIRE's bundle only after old client credentials have been retired. ADAE publishes a new context without the old root. New handshakes from old-root clients fail the TLS handshake; requests on already-open old-root connections fail the current ASGI peer-verification gate.
6. Retain historical public certificates/keys in the organization's evidence archive as required for historical verification; ADAE does not write or retain server private-key files on disk after loading the SSLContext.

A candidate SVID/context that fails validation is not published. ADAE may continue using the last-known-good server certificate only if that certificate still verifies under the *current* trust bundle, remains time-valid, and is not revoked by the current CRL snapshot. If the old certificate is no longer trusted, has expired, or is revoked, ADAE clears the current TLS snapshot and fails closed rather than rolling back to an untrusted identity.

## Key custody and cleanup

The X.509 Workload API client keeps the private key in process memory. To load it into OpenSSL, ADAE creates a private temporary directory (0700) with a PKCS#8 key file (0600), loads the certificate and key into a fresh `SSLContext`, and removes the temporary directory immediately. No key or SVID token is logged. The old SSLContext remains in memory only as long as references held by in-flight handshakes/streams require it; no persistent key file is created.

## Validation

`tests/test_x509_tls_rotation.py` uses real local TLS sockets and synthetic certificate authorities to test:

- SNI-based context selection with no listener restart.
- Exact SNI enforcement and no-SNI rejection.
- Server certificate switch and CA overlap (old and new clients both connect).
- Trust-root pruning (old-root clients fail, new-root clients continue).
- PermissionDenied and unavailable identity fail-closed behavior.
- Last-known-good rollback while still trusted; refusal to roll back after old CA removal.
- Client certificate CRL revocation at the ASGI authorization boundary.
- Managed host lifespan ordering: SPIRE rotation is initialized before the serving listener's context is created, and shut down with the runtime.

These tests use a deterministic Workload API test source and do not claim a customer SPIRE deployment or a live SPIRE CA revocation event. The earlier SPIRE v1.16.0 integration test confirmed live Workload API X.509/JWT retrieval; its disposable SPIRE configuration did not publish CRLs.

## Operational boundaries

- Existing TLS sessions are not forcibly disconnected by this feature. Each request rechecks the peer against the newest trust/CRL policy; an operator may additionally drain connections through the process/load balancer policy after a CA rollover.
- The feature is SNI-only; clients must send the configured SNI DNS name and validate the corresponding DNS SAN.
- There is no dynamic configuration reload for client SPIFFE allowlists, CRL-required policy, SNI DNS name or cross-layer relay policy. Those host-owned policy changes require a controlled restart.
- OCSP, independent witness anchoring, customer trust-domain validation, sustained-load rotation under production traffic, and multi-region distribution remain separate gates.
- No production listener or customer action was exercised by the local tests.
