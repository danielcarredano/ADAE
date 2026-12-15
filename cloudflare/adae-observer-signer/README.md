# ADAE Cloudflare ML-DSA observer signer

This directory contains a dedicated Worker intended to sign ADAE transport-observer
JWS inputs. It is separate from the existing `aegiscommand-api` and
`aegiscommand-legal` Workers. This repository change does not create, configure,
or deploy the Worker.

## Runtime requirements

- Cloudflare Workers Web Crypto with the `webcrypto_modern_algorithms`
  compatibility flag enabled.
- ML-DSA-44, ML-DSA-65, or ML-DSA-87, matching the ADAE observer key registered
  with the ASGI verifier.
- A `secret_key` binding named `OBSERVER_SIGNING_KEY`, in RFC 9964 AKP JWK
  format, with the matching ML-DSA algorithm and `usages: ["sign"]` only.
- A `secret_text` binding named `OBSERVER_PROXY_TOKEN` containing a
  randomly generated high-entropy bearer token of at least 32 bytes.
- A dedicated Cloudflare Access service token scoped to this Worker; the Go
  proxy sends its `CF-Access-Client-Id` and `CF-Access-Client-Secret`
  headers on both endpoint requests.
- A native Worker rate-limit binding named `OBSERVER_RATE_LIMITER`, with
  a 120-request / 60-second simple limit.
- Non-secret variables `OBSERVER_KEY_ID` and `OBSERVER_ALGORITHM`.
- Worker version metadata must include `compatibility_flags: ["webcrypto_modern_algorithms"]`; do not omit this opt-in.

The private JWK uses the RFC 9964 seed form. Its `kty` is `AKP`, `alg`
matches the ML-DSA parameter set, `pub` is the base64url public key, and
`priv` is the base64url 32-byte seed. The JWK belongs only in Cloudflare's
secret-key binding provisioning request. Never place it in the repository,
a variables block, a CI log, or the Go proxy configuration.

Example native rate-limit binding metadata:

```json
{
  "name": "OBSERVER_RATE_LIMITER",
  "type": "ratelimit",
  "namespace_id": "2026121301",
  "simple": { "limit": 120, "period": 60 }
}
```

Example signing-key binding metadata (placeholders only; not a deployable key):

```json
{
  "name": "OBSERVER_SIGNING_KEY",
  "type": "secret_key",
  "format": "jwk",
  "algorithm": { "name": "ML-DSA-65" },
  "usages": ["sign"],
  "key_jwk": {
    "kty": "AKP",
    "alg": "ML-DSA-65",
    "pub": "<base64url-public-key>",
    "priv": "<base64url-32-byte-seed>"
  }
}
```

The Worker checks runtime support for the selected ML-DSA algorithm and the
bound key's type, algorithm, non-extractability and sign-only usage before
serving either endpoint. The public endpoint derives a
verification key using `crypto.subtle.getPublicKey()`, exports only its public
AKP JWK, and refuses a JWK with a defined `priv` value. Cloudflare's JWK export
may expose an own `priv` property whose value is `undefined` for public keys;
that is not private key material and is omitted by JSON serialization. The
signing endpoint accepts raw ML-DSA input bytes only, caps messages at 4096
bytes, and signs using Web Crypto with the empty ML-DSA context required by
RFC 9964.

## HTTP API

Both endpoints require Cloudflare Access service-token authentication via
`CF-Access-Client-Id` and `CF-Access-Client-Secret`, plus the independent
`Authorization: Bearer <OBSERVER_PROXY_TOKEN>` check. The Access token pair
must be dedicated to this Worker; do not reuse the AEGIS API's service token.

After bearer authentication, the Worker consumes a native
`OBSERVER_RATE_LIMITER` binding using one stable signer-wide key. The
configured staging limit is 120 combined requests per 60-second period across
the public-key and signing endpoints. A denied request receives HTTP 429; a
missing or failed limiter fails closed with HTTP 503. This is an additional
request-abuse control, not a substitute for Access or the signer's own
authorization checks.

- `GET /v1/public-key` returns `{kid, algorithm, public_key}`, where
  `public_key` is the base64url-encoded raw ML-DSA public key.
- `POST /v1/sign` accepts `application/octet-stream`, plus
  `X-ADAE-Observer-KID` and `X-ADAE-Algorithm`, and returns
  `{kid, algorithm, signature}`.

The Go proxy independently pins the public-key bytes in its protected
`observer_public_key_file`, compares them with the Worker on startup, and
locally verifies every signature before using it. A Worker URL, key ID or
algorithm change cannot silently replace the pinned key.

## Local validation

The private npm package version (`0.1.0`) identifies this internal test/deployment package; it is not an ADAE product release version.

Install the pinned development toolchain and run both suites:

```sh
npm ci
npm test
```

`npm test` runs the Node.js unit tests, the Cloudflare Workers Vitest suite,
and a cross-language Go verifier check. The Workers suite runs inside the
local `workerd` runtime with `webcrypto_modern_algorithms` enabled. It exercises
ML-DSA-65 and ML-DSA-87 support, signing and verification, tamper rejection,
`timingSafeEqual`, non-extractable sign-only private keys, AKP JWK import/export,
public-key bootstrap, and fail-closed rejection of extractable private keys.

The cross-language check generates ephemeral ML-DSA-65 and ML-DSA-87 keys in
`workerd`, asks the Worker handler to sign a short raw message for each
parameter set, then passes only the public key, message and signature through
mode-0600 temporary files to ADAE's Go `filippo.io/mldsa` verifier. Go must
accept each original signature and reject a tampered message. The private keys
are never exported or written to disk.

These local runtime tests use ephemeral test keys. The cross-language check
proves workerd-to-Go signature-format interoperability for an ephemeral test
key; it does not exercise a Cloudflare-deployed `secret_key` binding, Access
service-token enforcement, the Go proxy's HTTPS/Access transport path against
the hosted Worker, or live key rotation. Those remain separate staging gates;
a passing local workerd run must not be described as a live Cloudflare
service-binding or hosted-signing result.

## Deployment gates

Do not enable production traffic until all of the following have been proven
against a dedicated staging Worker:

1. The actual Cloudflare `secret_key` binding resolves to a private
   `CryptoKey` that is non-extractable and has exactly the `sign` usage.
   The Worker fails closed if these runtime properties differ.
2. ML-DSA signatures from the deployed Worker verify in ADAE's Go
   `filippo.io/mldsa` verifier for each algorithm that will be enabled.
3. A dedicated Cloudflare Access service token and a deny-by-default
   service-token policy are configured for this Worker, and the native
   rate-limit binding is present and tested; retain the high-entropy bearer
   token as defense in depth.
4. Public-key bootstrapping and rotation are tested: register and validate
   the new observer public key in PostgreSQL first, update the Worker key,
   update the proxy's pinned key and `kid`, then revoke the old key only
   after transition.
5. Cold starts, Worker errors, throttling, timeouts and regional availability
   are tested. The Go proxy fails closed on unavailable or invalid signing.

A Cloudflare Worker key binding is a provider-managed signing capability; it
is not represented here as an HSM, a FIPS-validated module, hardware
attestation, or CNSA 2.0 compliance. The API accepts private key material
during provisioning, so use an approved, controlled key-generation and
provisioning procedure. No key is generated or provisioned by this repository
change.
