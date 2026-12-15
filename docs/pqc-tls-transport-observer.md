# Go PQ TLS transport observer

This milestone adds a Go TLS termination adapter for deployments where the
ASGI server cannot expose the negotiated TLS named group. It does not claim
that Python `scope["extensions"]["tls"]` contains a post-quantum group; the
measurement is taken from the accepted Go `*tls.Conn`.

## Request path

1. A workload connects to the Go proxy over TLS 1.3 with a client X.509-SVID.
   The Go proxy requires and verifies the client certificate against the current
   SPIFFE X.509 trust bundle.
2. The proxy reads the signed ML-DSA crypto-policy JWS and verifies its
   signature, tenant, exact target SPIFFE ID, validity interval, minimum epoch,
   parent digest and TLS group allowlist. The policy inputs and trusted public
   key are deployment-owned files; the agent does not supply them.
3. The proxy restricts negotiation to TLS 1.3 and the named groups implemented
   by this Go build. The executable explicitly maps `X25519MLKEM768` and
   `SecP384r1MLKEM1024`; the latter is the RFC 10024 hybrid group using
   ML-KEM-1024 with P-384. A policy naming another group fails startup; the
   proxy never silently substitutes a classical group.
4. For each accepted request, the Go middleware reads the negotiated group,
   peer certificate, peer SPIFFE URI SAN and verified chain from the actual
   server-side TLS connection. It binds the method, decoded path, raw query,
   body digest and exact single Content-Type value into a canonical request
   digest. Requests declaring or carrying HTTP trailers are rejected because
   trailer fields are outside this profile. The proxy signs the measured TLS
   facts and request digest as a compact ML-DSA observer JWS using a dedicated
   observer key. A short-lived HMAC-SHA-256 envelope additionally protects the
   local Go-proxy-to-ASGI process boundary and carries the peer certificate
   chain for independent reconstruction. Any client-supplied observation
   header is removed and replaced.
5. The Go reverse proxy forwards to ADAE over a Unix-domain socket and injects
   the separate edge-authorization secret. The ASGI host independently
   verifies the signed crypto-policy JWS, trusted observer-key status, ML-DSA
   signature, policy epoch/digest/target, request digest, TLS 1.3 hybrid group,
   peer certificate fingerprint and SVID lifetime. It rebuilds the peer chain
   against its independently pinned trust bundle and checks CRLs. After
   buffering the exact request body, it atomically consumes the observer nonce
   through a restricted PostgreSQL RPC before passing the body to the MCP app.
   The ASGI host refuses HMAC-only production mode and direct TCP serving when
   this mode is enabled.

The ML-DSA JWS independently authenticates the observer's signed record of
the TLS and request measurements. The HMAC remains a separate local
process-boundary integrity mechanism; it is not the independent observer
signature and does not replace X.509/SPIFFE verification. Both verifier key
sets are deployment-owned and provisioned independently of the requesting
workload.

The current observer private key is loaded by the Go proxy from a protected
seed file. This is a distinct signing identity from the crypto-policy issuer,
but it is not protected by a hardware-backed key custody or remote attestation boundary in this
milestone. A compromised proxy process or observer seed can therefore forge
observer statements. Treat this as a cryptographically signed, host-measured
transport record—not as a hardware-backed measurement or a workload signature.
The Go proxy and ASGI host must still run on a controlled machine, the HMAC
secret and observer seed must be protected, and the ASGI Unix socket directory
must remain private.

## Required host environment

```sh
ADAE_REQUIRE_PQ_TLS_OBSERVATION=true
ADAE_PQ_TLS_SHARED_SECRET_FILE=/etc/adae/pq-bridge.secret
ADAE_PQ_TLS_PROXY_SPIFFE_ID=spiffe://example.org/ns/prod/sa/adae-pq-proxy
ADAE_PQ_TLS_PEER_SPIFFE_ID=spiffe://example.org/ns/prod/sa/agent-workload
ADAE_PQ_TLS_POLICY_DIGEST=sha256:<64-lowercase-hex-digits>
ADAE_PQ_TLS_POLICY_JWS_FILE=/etc/adae/crypto-policy.jws
ADAE_PQ_TLS_POLICY_PUBLIC_KEY_FILE=/etc/adae/policy-mldsa65.pub
ADAE_PQ_TLS_POLICY_KEY_ID=crypto-policy-root-2026
ADAE_PQ_TLS_POLICY_KEY_ALGORITHM=ML-DSA-65
ADAE_PQ_TLS_POLICY_KEY_ISSUER=adae-security-root
ADAE_PQ_TLS_POLICY_KEY_NOT_BEFORE=2026-01-01T00:00:00Z
ADAE_PQ_TLS_POLICY_KEY_NOT_AFTER=2027-01-01T00:00:00Z
ADAE_PQ_TLS_POLICY_KEY_REVOKED=false
ADAE_PQ_TLS_TENANT_ID=00000000-0000-4000-8000-000000000123
ADAE_PQ_TLS_MINIMUM_POLICY_EPOCH=1
ADAE_PQ_TLS_PARENT_POLICY_DIGEST=
ADAE_PQ_TLS_OBSERVER_PUBLIC_KEY_FILE=/etc/adae/observer-mldsa65.pub
ADAE_PQ_TLS_OBSERVER_KEY_ID=adae-observer-2026
ADAE_PQ_TLS_OBSERVER_KEY_ALGORITHM=ML-DSA-65
ADAE_PQ_TLS_OBSERVER_KEY_NOT_BEFORE=2026-01-01T00:00:00Z
ADAE_PQ_TLS_OBSERVER_KEY_NOT_AFTER=2027-01-01T00:00:00Z
ADAE_PQ_TLS_OBSERVER_KEY_REVOKED=false
ADAE_PQ_TLS_ALLOWED_GROUPS=X25519MLKEM768
ADAE_PQ_TLS_MAX_AGE_MS=5000
ADAE_PQ_TLS_PEER_TRUST_BUNDLE_FILE=/etc/adae/spiffe-trust-bundle.pem
ADAE_PQ_TLS_PEER_CRL_FILE=/etc/adae/spiffe-current.crl.pem
ADAE_PQ_TLS_REQUIRE_PEER_CRL=true
ADAE_SPIFFE_X509_CRL_STATE_FILE=/var/lib/adae/crl-state.json
ADAE_HOST_UNIX_SOCKET=/run/adae/asgi.sock
ADAE_REQUIRE_MTLS=false
ADAE_REQUIRE_CROSS_LAYER_BINDING=true
ADAE_REQUIRE_EDGE_AUTH=true
ADAE_EDGE_SHARED_SECRET=<the exact ASCII value held in edge-authorization.secret>
```

Install the Python package and configure the protected host environment, then
start the ASGI host first with `adae-host`. Build the separate Go terminator
from the repository root and start it as the **same operating-system user**:

```sh
cd interop/go
go build -trimpath -ldflags="-s -w" -o /usr/local/bin/adae-pq-tls-proxy ./cmd/adae-pq-tls-proxy
/usr/local/bin/adae-pq-tls-proxy --config /etc/adae/pq-tls-proxy.json
```

Apply the mirrored
20261212050000_adae_transport_observer_nonce_v1.sql migration before
starting the host. It creates the tenant-scoped, RLS-protected nonce table and
grants the backend role only the atomic consume RPC; direct table access is
revoked. The host requires a ledger exposing that RPC and fails startup if it
is absent. Register each observer public key through the observer-key
registration RPC before enabling the proxy; revoke it through the terminal
observer-key revocation RPC when rotating or responding to compromise. Every
request compares the configured key fingerprint to the durable registry and
checks that the signed policy epoch/digest remains the latest published
policy and that its signing key is still active. PostgreSQL serializes these
checks against policy publication and key revocation, and uses its own clock
to validate the short expiry window.

Run both as supervised services with restart-on-failure and protected secret
injection. The proxy must have read access to the SPIRE Workload API socket,
policy/key files and both secret files. The host must have read access to the
pinned peer trust bundle and CRL, plus write access to its persistent CRL
high-water store. Do not expose the ASGI Unix socket or the SPIRE socket to
untrusted containers or workloads.

Create `/run/adae` before startup with mode `0700`, owned by the service user.
The host binds the UDS with mode `0600` and passes the already-bound file
descriptor to Uvicorn (rather than Uvicorn's path-based binder, which sets
`0666`). It refuses an existing socket path and on shutdown removes only the
same socket inode it created. Start the host first so the UDS exists; the Go
proxy verifies the parent directory is private, the socket mode is `0600`, and
the socket owner is the same service user. Set
`ADAE_HOST_UNIX_SOCKET` to the same path as the proxy's
`upstream_unix_socket`.

The bridge secret file must contain 32–4096 raw bytes, with mode `0400` or
`0600`, and no group/world permissions. The Go proxy reads the same file as
`bridge_secret_file`. The edge secret is a separate ASCII value of at least 32
bytes without line breaks; the host receives that value in
`ADAE_EDGE_SHARED_SECRET`, and the proxy reads the same bytes from
`edge_authorization_secret_file`. Never put either value in source control or
pass them as command-line arguments.

The ASGI-side peer trust bundle is independently used to rebuild the exact
DER chain carried inside the HMAC proof. Keep this bundle synchronized with
the SPIRE trust domain and update it before activating a CA rollover.
`ADAE_PQ_TLS_REQUIRE_PEER_CRL` defaults to `true`. A current PEM CRL bundle is mandatory and
must include an applicable CRL for each non-root certificate issuer. CRL
signatures, issuer/AKI binding, freshness, CRL numbers, and revocation entries
are checked by ADAE's existing `X509CrlVerifier`. Configure either
`ADAE_SPIFFE_X509_CRL_STATE_FILE` or
`ADAE_SPIFFE_X509_CRL_STATE_DATABASE_URL` for persisted monotonic CRL-number
state. The ASGI host refuses CRL-enabled startup unless exactly one persistent
state backend is configured. The CRL file and peer trust bundle are loaded at host startup, so
update them through a controlled deployment and restart the host to activate
new material.

## Proxy config

Run `adae-pq-tls-proxy --config /etc/adae/pq-tls-proxy.json` with this shape;
all paths must be absolute and all referenced files must be provisioned by the
deployment operator. The config file must be a regular file not writable by
group/other. Unknown JSON properties are rejected. Every referenced file must
be reached through real, non-symlink directories owned by root or the proxy
service user; no directory in the path may be group/world writable, except a
root-owned sticky ancestor such as `/tmp` (which cannot be the file's immediate
parent). Secret files must be owned by the proxy service user and have mode
`0400` or `0600`. Public policy/config files must be owned by root or the proxy
service user and must not be group/world writable.

```json
{
  "listen_address": "0.0.0.0:8443",
  "upstream_unix_socket": "/run/adae/asgi.sock",
  "spiffe_workload_api_socket": "/run/spire/sockets/agent.sock",
  "server_spiffe_id": "spiffe://example.org/ns/prod/sa/adae-pq-proxy",
  "server_name": "adae-proxy.example.org",
  "trust_domain": "example.org",
  "policy_jws_file": "/etc/adae/crypto-policy.jws",
  "policy_public_key_file": "/etc/adae/policy-mldsa65.pub",
  "policy_key_id": "crypto-policy-root-2026",
  "policy_key_algorithm": "ML-DSA-65",
  "policy_key_issuer": "adae-security-root",
  "policy_key_not_before": "2026-01-01T00:00:00Z",
  "policy_key_not_after": "2027-01-01T00:00:00Z",
  "policy_key_revoked": false,
  "tenant_id": "tenant-123",
  "peer_spiffe_id": "spiffe://example.org/ns/prod/sa/agent-workload",
  "minimum_policy_epoch": 1,
  "parent_policy_digest": "",
  "bridge_secret_file": "/etc/adae/pq-bridge.secret",
  "observer_key_id": "adae-observer-2026",
  "observer_key_algorithm": "ML-DSA-65",
  "observer_signer_type": "cloudflare_worker",
  "observer_cloudflare_worker_url": "https://adae-observer-signer.<your-subdomain>.workers.dev",
  "observer_cloudflare_token_file": "/etc/adae/cloudflare-observer.token",
  "observer_cloudflare_access_client_id_file": "/etc/adae/cloudflare-access-client-id",
  "observer_cloudflare_access_client_secret_file": "/etc/adae/cloudflare-access-client-secret",
  "observer_public_key_file": "/etc/adae/observer.pub",
  "edge_authorization_secret_file": "/etc/adae/edge-authorization.secret",
  "peer_crl_source": "file",
  "peer_crl_file": "/etc/adae/spiffe-current.crl.pem",
  "peer_crl_state_file": "/var/lib/adae/peer-crl-state/high-water.json",
  "require_peer_crl": true,
  "policy_max_lifetime_seconds": 2592000
}
```

The policy public-key file contains unpadded base64url-encoded ML-DSA public-key
bytes. `observer_key_id` is the JOSE `kid` registered with the ASGI verifier and is pinned independently of the Cloudflare Worker URL. In production, use
`observer_signer_type="cloudflare_worker"`. The Go proxy requires an HTTPS
Worker origin, a protected bearer-token file or inherited descriptor, separate
protected Cloudflare Access client-ID and client-secret files or inherited
descriptors, and a separately pinned base64url-encoded raw ML-DSA public-key
file. Both Access credential inputs must be non-empty printable ASCII without
whitespace; the client secret must contain at least 32 bytes. They are read
with the same service-user ownership and 0400/0600 permissions as other proxy
secrets. The Go proxy sends `CF-Access-Client-Id` and
`CF-Access-Client-Secret` on the public-key bootstrap and signing requests;
the independent bearer token remains as defense in depth. Use a dedicated
Access service token restricted by a deny-by-default policy to this Worker;
do not reuse an existing AEGIS API token. At startup the proxy fetches
`GET /v1/public-key`, checks the returned `kid` and algorithm, and compares
the returned public-key bytes against the local pinned key before accepting
requests. Each signing request is bounded, sent as raw bytes to
`POST /v1/sign`, and the returned signature is verified locally with the
pinned ML-DSA public key before use. Redirects and non-HTTPS production
endpoints are rejected.

The dedicated Worker source is in
`cloudflare/adae-observer-signer/`. Configure its
`OBSERVER_SIGNING_KEY` as a Cloudflare `secret_key` binding using the
RFC 9964 `AKP` JWK format, the matching `ML-DSA-44`, `ML-DSA-65` or
`ML-DSA-87` algorithm, and `usages=["sign"]` only. Configure
`OBSERVER_PROXY_TOKEN` as a Worker secret, and set the non-secret
`OBSERVER_KEY_ID` and `OBSERVER_ALGORITHM` values independently. The Worker
checks that its bound key is a non-extractable private key with only signing
usage, derives and publishes its public key, rejects key/algorithm mismatches,
and exposes no private-key export route. Keep the Worker endpoint restricted
to the proxy using a high-entropy bearer secret; add Cloudflare Access service
authentication and rate limiting at the edge before production exposure.

This Cloudflare binding is a provider-managed signing capability, **not a
claim of HSM-backed key custody, hardware attestation, FIPS validation, or
CNSA 2.0 compliance**. The private JWK is supplied to Cloudflare when the
signing binding is provisioned; it is not stored in the ADAE repository and
does not enter the Go proxy. The runtime key's non-extractability and signing
capability are checked by the Worker at request time, but the end-to-end
properties still require a live Cloudflare staging test before production use.
The repository does not provision a signing key or deploy the Worker.

`observer_signer_type="file_seed"` is retained only for isolated development
and test environments. In that mode, `observer_private_key_file` or an
inherited protected descriptor supplies the raw ML-DSA seed and the file must
have mode 0400 or 0600, owned by the proxy service user. Never use this mode
for production or copy a seed to the ASGI host. The selected observer public
key is still configured independently on the ASGI host. The policy JWS file
contains the compact JWS on one line.

The Cloudflare signer adapter has offline HTTP conformance tests for pinned
public-key bootstrapping, request authentication, raw-message signing,
response metadata and local signature verification. A live deployment must
still validate the account's actual `secret_key` binding semantics,
non-extractability, Worker compatibility flag/runtime, Cloudflare Access
policy, request latency/quotas and key-rotation procedure before production
use. The disposable SPIRE CI lab continues to use ephemeral `file_seed`
keys; it does not access a live Cloudflare key or endpoint.

The selected trusted
key must match the protected JWS `kid`, `alg` and issuer, and its validity
window and explicit non-revoked state are checked on startup. Epoch and parent
values are deployment-provisioned anti-rollback inputs; this executable does
not yet own a durable monotonic policy high-water store. Production policy
rotation must update those inputs through an independently protected control
plane and must not lower the stored minimum epoch.

The proxy refreshes its server X.509-SVID and the SPIFFE trust bundle for each
new TLS handshake. When require_peer_crl is enabled, its Go VerifyConnection
callback re-reads the protected PEM CRL bundle after standard certificate-chain
verification and before the handshake is accepted. Every non-root certificate
in the verified peer chain must have a current, issuer/AKI-matching CRL signed
by a CA with cRLSign; full CRLs must carry a CRL number and valid nextUpdate.
Delta, indirect and scoped CRLs are rejected. A revoked certificate,
missing/expired CRL, invalid signature, rollback or same-number equivocation
fails the TLS handshake before any HTTP request is forwarded. The bundle is
re-read for each new connection, so deployment automation must replace it
atomically. Session tickets remain disabled so resumption cannot skip a new
CRL check.

The proxy's CRL high-water file is a per-host local persistence boundary. Its
parent directory must be a real service-owned directory with no group/world
write access; the state and lock files are mode 0600. The ASGI verifier still
performs its independent CRL verification with the durable PostgreSQL
high-water backend, which is the cross-host control. This Go-side file does
not replace the ASGI PostgreSQL store.

Two explicit CRL sources are supported. Use peer_crl_source="file" with
peer_crl_file for a protected operator-managed PEM bundle, or
peer_crl_source="workload_api" with peer_crl_file empty to subscribe directly
to SPIFFE Workload API FetchX509Bundles. Native mode will not start until its
first stream response contains a non-empty, parseable CRL set. Each update
atomically replaces the in-memory snapshot; an empty set, malformed CRL or
stream interruption clears the snapshot immediately, and stream reconnection
is attempted. A new handshake fails closed until a usable fresh CRL set is
received again. CRL validity and issuer binding are still checked against the
actual verified client chain during each handshake.

The stream client and update/empty-set invalidation are covered by local gRPC
service tests. The disposable SPIRE 1.16.0 live lab returned zero Workload API
CRLs, so native CRL publication and refresh have not been demonstrated against
a real SPIRE server. For a deployment that does not publish CRLs through the
Workload API, use file mode and provision the bundle from a trusted CA
publication path. Keep the selected Go source synchronized with the ASGI-side
ADAE_PQ_TLS_PEER_CRL_FILE; ASGI retains its independent PostgreSQL-backed
high-water enforcement.

Use the repository-pinned Go 1.27.5 toolchain to build this executable; CI
pins that version. The proxy's explicit group allowlist includes
`X25519MLKEM768` and `SecP384r1MLKEM1024`; other policy groups are rejected at
startup until they are added and independently tested. A local TLS 1.3
handshake test on Go 1.26.12 proves that the latter group is actually
negotiated when both peers are restricted to it, and that a classical-only
peer cannot complete a handshake against that restricted listener. This is
synthetic-certificate local runtime evidence, not a live SPIRE deployment.
The recorded live SPIRE evidence below still covers `X25519MLKEM768` only.
The Uvicorn h11 incomplete-event limit and Go HTTP header limit are both
64 KiB to accommodate the bounded certificate-chain proof, SPIFFE JWT-SVID
and ordinary request headers.

## Explicit limits

- ADAE_PQ_TLS_ALLOW_HMAC_ONLY=true exists only for isolated tests and
  development compatibility. The application factory rejects it when
  ADAE_REQUIRE_PQ_TLS_OBSERVATION=true; do not configure it in production.
- This is a host-controlled TLS termination/proxy pattern. It is not a
  transparent observer of arbitrary existing client sockets or third-party
  TLS stacks.
- The bridge HMAC key is shared by the Go proxy and ASGI service. Compromise
  of either process or its secret defeats the process-boundary proof.
- Signed observer replay protection uses the PostgreSQL atomic consume RPC
  shared across host processes. The database migration must be applied before
  enabling strict host mode; unavailable storage, invalid expiry or nonce
  reuse fails closed.
- The proxy loads signed policy material at startup and refreshes SVID/trust
  data and its selected CRL source for new handshakes. The ASGI host currently
  loads its peer trust bundle and CRL configuration at startup. Live
  crypto-policy/key rotation, a shared monotonic
  policy-epoch store, synchronized root rotation and policy-key revocation
  propagation still require a host-owned control-plane integration.
- No live customer SPIRE deployment, production certificate rotation,
  distributed proxy deployment, hardware-backed key custody, or FIPS validation is demonstrated by
  these repository tests. Do not describe this milestone as certification or
  as proof that every agent or application is quantum-safe.

## Live SPIRE proxy verification

The opt-in `scripts/run_live_spire_independent_workloads.sh` workflow now also launches the actual `adae-pq-tls-proxy` against the disposable SPIRE Workload API after upstream-CA rollover and old-root pruning. It obtains distinct server/client SVIDs for separate workload UIDs, signs a short-lived crypto policy and observer key using the selected ML-DSA parameter set for the test only, then sends a real HTTP request through the Go proxy to an isolated ASGI-compatible Unix-socket verifier.

The ASGI verifier independently validates the proxy-to-ASGI proof, the peer SVID chain against the post-rotation SPIRE trust bundle, the ML-DSA-65 observer JWS, its request digest, and the edge-authorization secret. The Go test client confirms TLS 1.3 with `X25519MLKEM768` by default. A second client offering only classical X25519 must fail during the TLS handshake; it must not reach the ASGI application. Machine-readable, sanitized evidence for that original run is recorded in `docs/benchmark-evidence/2026-12-12/live-spire-pq-tls-proxy-v1.json`.

The same disposable lab can exercise the ML-KEM-1024/P-384 candidate using the explicit allowlisted override:

```sh
ADAE_LIVE_PQ_TLS_GROUP=SecP384r1MLKEM1024 \
  ADA_TEST_DATABASE_URL="$ADA_TEST_DATABASE_URL" \
  bash scripts/run_live_spire_independent_workloads.sh \
  build/verification/live-spire-pq-tls-secp384r1-mlkem1024.json
```

A stronger combined run selects ML-DSA-87 for both the signed crypto policy and transport-observer evidence:

```sh
ADAE_LIVE_PQ_TLS_GROUP=SecP384r1MLKEM1024 \
  ADAE_LIVE_MLDSA_ALGORITHM=ML-DSA-87 \
  ADA_TEST_DATABASE_URL="$ADA_TEST_DATABASE_URL" \
  bash scripts/run_live_spire_independent_workloads.sh \
  build/verification/live-spire-pq-tls-secp384r1-mlkem1024-mldsa87.json
```

The recorded run passed on a fresh disposable PostgreSQL database and SPIRE 1.16.0 lab. It measured the actual TLS 1.3 `SecP384r1MLKEM1024` group, independently verified the ML-DSA-87 policy and observer signatures, verified the peer SPIFFE SVID chain, rejected a classical-only TLS peer before HTTP dispatch, and rejected PostgreSQL-backed observer-proof replay. The lab also completed CA rollover and a 120-second mTLS/revocation soak covering 6,000 requests with zero duplicate durable action IDs. Sanitized result: `docs/benchmark-evidence/2026-12-15-live-spire-pq-tls-secp384r1-mlkem1024-mldsa87.json`.

This is still a disposable local lab, not external/customer staging. It uses ephemeral test keys, not KMS/HSM custody. The test proves PQ TLS key establishment and PQ signatures for the crypto policy and transport observer, but does not prove that SPIRE-issued SVID certificate signatures, every ADAE delegation/revocation/receipt signature, or every downstream connection uses CNSA 2.0 algorithms. It is not CNSA 2.0 compliance, FIPS validation or government approval. The Workload API returned zero CRLs, so native live CRL publication/refresh remains unverified.

This is a disposable local interoperability test, not a production deployment. The ASGI smoke backend uses an in-memory replay cache; PostgreSQL-backed observer nonce admission is exercised separately by the migration/database tests. The test ML-DSA keys are ephemeral and are not protected by hardware-backed key custody. No FIPS validation, CNSA 2.0 compliance, or government approval is claimed. Go TLS handshake rejection is tested against synthetic, CA-signed CRLs and a generated X.509 chain. Native Workload API CRL streaming, updates, empty-set invalidation and startup failure are covered by local gRPC service tests. SPIRE 1.16.0's live Workload API returned no CRLs in this lab, so native CRL publication and refresh against a real SPIRE server remain unverified.
