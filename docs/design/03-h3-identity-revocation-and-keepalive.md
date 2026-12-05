# H3 / M6 — identity revocation, per-request epochs, keep-alive enforcement

Status: implemented in 0.18.0 (`revocation_subjects.py`, `revocation_authority.py`,
`connection_guard.py`, migrations `20261202000200`, `20261202000300`,
`20261202000900`).

## Typed revocation subjects

Revocation events keep their shape (one revoked digest per epoch); the digest is
typed by construction, so delegations, keys and identities share one ordered,
acknowledged, append-only stream:

| kind | digest |
|---|---|
| delegation | `sha256(JCS(signed envelope))` (unchanged) |
| key (agent/issuer/executor/org/root) | hex of the RFC 7638 SHA-256 thumbprint |
| principal (issuer, delegatee, SPIFFE workload, executor) | `sha256(JCS({"adae_subject":"principal/1","value":P}))` |
| certificate | `sha256("adae-x5t#S256:" ‖ SHA-256(DER))` |

The same functions exist in SQL (`ada_principal_subject_digest_v1`,
`ada_key_subject_digest_v1`, `ada_chain_revocation_subjects_v1`); a test
cross-checks Python and SQL with hostile strings (quotes, tabs, control
characters, non-ASCII).

## Where revocation is enforced

* **Acceptance**: `accept_request` derives the dependency set (every hop's
  delegation, issuer, delegatee and delegatee key; the root key in both digest
  forms; the consumer/executor workload; extra transport subjects), evaluates it
  with `compute_revocation_cascade` for an explainable denial, and
  `ada_accept_action_v4` re-derives the chain part from the signed bytes and
  re-checks everything under the tenant revocation lock.
* **Execution**: `ada_claim_action_execution_v1` re-checks the stored subject
  set plus the executor principal under the same lock.
* **Every HTTP request**: `RevocationConnectionGuard` (below).

`compute_revocation_cascade` no longer aborts on a future-effective revocation
(L8); such an entry is ignored until it becomes effective.

## Per-request revocation epoch

Each request carries the last revocation epoch the caller observed and when
(`RevocationEpochClaim(epoch, observed_at)`; MCP tool arguments
`revocation_epoch`/`revocation_epoch_observed_at`; HTTP body
`revocation_epoch`; optional HTTP header `ADAE-Revocation-Epoch: <n>;
observed=<unix>`). Under the lock the claimed epoch must equal the durable head
(`revocation_epoch_gap` otherwise) and the observation must be at most
`max_epoch_staleness_seconds` old (default 5, `revocation_epoch_stale`). A
denial returns the current epoch so a well-behaved client refreshes and
retries. This is in addition to the existing consumer acknowledgement check.

## Keep-alive / HTTP/2 connections

`RevocationConnectionGuard` is an ASGI middleware installed by
`ProductionHostRuntime.app`:

* the transport identity is the mTLS peer (ASGI TLS extension; SPIFFE URI SAN
  + RFC 8705 `x5t#S256`); tenant comes from a registered trust-domain mapping;
* **no per-connection authorization cache**: every request/stream queries the
  revocation oracle (the ledger) for the identity's subjects;
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:23622d37db4978c1316c0aef4808b3db80ad4d9f3d4b5854883d6be45fa523cc -->

* when the server supplies state scoped to a live socket, it remembers that the
  socket was revoked. A new socket always starts with fresh state, even if it
  reuses the same endpoints. Without this state, each request queries the ledger;
* a denied request signals `Connection: close` or invokes the
  `adae.close_connection` callback if present;
* `on_revocation(digests)` lets the outbox consumer mark matching live sockets
  revoked and invoke their registered close callbacks. The registry releases its
  entries when the server releases the socket state;

<!-- /coderabbit-ai-generated:v1 -->
* failures (no identity, unknown trust domain, oracle down) fail closed.

Tests run a real uvicorn server, reuse one keep-alive socket (asserted by the
client port), revoke mid-stream (in memory and through the durable ledger) and
show the next request on that socket is refused.

## Scoped revocation authority (M6)

Signed revocation requests (`adae-revocation-request+jws`, JCS, EdDSA) are
verified by `verify_revocation_request`:

* `tenant` authority: a key registered as an active `revocation_authority` trust
  anchor may revoke any subject in the tenant;
* `delegation` authority: the issuer of hop *h* of a verified scope chain,
  signing with the key that signs hop *h*, may revoke only delegations at hops
  ≥ *h*, the delegatees of those hops and their delegated keys — never its
  ancestors, itself, workloads, executors or certificates.

`PostgresLedger.append_scoped_revocation` appends the event and an
`ada_revocation_authorizations` row (authority kind, revoker, key thumbprint,
scope chain digest, hop) atomically via `ada_append_authorized_revocation_v1`.

## Limits

* The legacy `ada_append_revocation_event` RPC remains for compatibility; it
  trusts `service_role`. New deployments should only grant the scoped RPC to the
  revocation service (documented in the PR).
* HTTP/2 GOAWAY needs server cooperation (closer hook); with uvicorn/h11 the
  guard closes HTTP/1.1 connections via `Connection: close` and denies each
  HTTP/2 stream individually.
* Each guarded request costs two indexed queries; see M5 for the planned
  watermark optimisation.
