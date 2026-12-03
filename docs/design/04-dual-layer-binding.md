# Item 4 — dual-layer binding on the request path

Status: implemented in 0.18.0 (`binding.py`, `connection_guard.py`, `oidc.py`,
`enterprise_authorization.py`, `PostgresLedger.verify_and_consume_http_bundle`,
migration `20261202000400`).

## Goal

A request is accepted only when four identities agree and the final delegatee
proves possession of its delegated key:

| layer | identity | evidence |
|---|---|---|
| network | mTLS peer | X.509-SVID SPIFFE URI SAN + RFC 8705 `x5t#S256` |
| workload | JWT-SVID | `verify_jwt_svid`, subject must equal the mTLS peer |
| OAuth | access token | RFC 8705 `cnf.x5t#S256` must equal the peer certificate |
| application | final delegatee of the signed chain | must be the peer SPIFFE ID or a workload registered for it (`ada_principal_workload_bindings`) |
| PoP | final delegatee's `delegatee_signing_key` | RFC 9421 signature (HTTP path) or `adae-delegatee-pop+jws` (MCP path) |

The tenant is derived from the verified SPIFFE trust domain through
`ada_tenant_trust_domains` (HTTP path, connection guard) or an admin registry via
`OidcJwksTokenVerifier(tenant_resolver=…)` (M3). A raw IdP tenant claim that
conflicts is rejected; it is never the source of truth.

## HTTP path

`verify_and_consume_http_bundle(message, body, transport, verified_svid,
access_token_claims=None, require_certificate_bound_token=True)`:

1. tenant ← trust domain registry (`trust_domain_not_registered`);
2. RFC 9421 signature verified **only** with the terminal delegatee key named in
   the signed chain (a signature by any other hop's key fails);
3. `verify_request_binding` checks SVID ↔ peer, token `cnf` ↔ certificate, token
   tenant, token subject, delegatee ↔ peer/workload (`binding_mismatch`);
4. `accept_request` verifies the chain (which proves the terminal key is the one
   delegated by its parent), adds the transport subjects (peer principal and
   certificate) to the revocation dependency set, and records the binding
   evidence in the receipt.

The executor-key trust anchor is no longer what authorizes the HTTP signature;
the delegated key is.

## MCP path

`adae_authorize_action` takes `delegatee_proof`, a 60-second EdDSA JWS by the
terminal delegatee key over `{aud, tenant_id, request_digest, cnf, jti, iat,
exp}` where `request_digest` commits to the action, resource, audience, amount,
currency, parameters digest and chain digests. The backend verifies it with the
terminal `delegatee_signing_key`; the proof's `jti` is the ledger nonce, so a
replayed proof is a `ReplayDetected`. The 0.17 string-only `sub == delegatee`
check remains as an additional constraint, no longer the binding.

At the connection, `RevocationConnectionGuard(require_certificate_bound_token=True)`
rejects bearer tokens whose `cnf.x5t#S256` is missing or differs from the peer
certificate, and tokens whose tenant claim differs from the trust-domain tenant.
Signature verification of the token stays in the MCP auth layer behind it, so a
forged `cnf` cannot pass both.

`OidcJwksTokenVerifier` gains `tenant_resolver`, `require_certificate_bound`
and `require_at_jwt_typ` (L3).

## Tests

`tests/test_binding_postgres.py` (real PostgreSQL): positive bound request with
binding evidence and replay detection; signature by a non-terminal hop key;
SVID subject swap and audience swap; unbound token, other certificate, tenant
claim conflict, foreign token subject; body tenant vs trust-domain tenant;
unregistered trust domain; non-SPIFFE delegatee with and without a workload
binding. MCP: missing/forged/replayed/mismatched proofs in
`tests/test_enterprise_authorization.py`; connection-level RFC 8705 checks in
`tests/test_connection_guard.py`; OIDC registry tenant and `cnf` requirements in
`tests/test_oidc.py`.

## Limits

* `verify_cross_layer_binding` (relay-policy variant) remains for hop receipts.
* DPoP (RFC 9449) is not implemented; RFC 8705 mTLS binding is the supported
  sender constraint.
