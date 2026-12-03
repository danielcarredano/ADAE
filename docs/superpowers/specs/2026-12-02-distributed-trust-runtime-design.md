# ADAE Distributed Trust Runtime v1 Design

## Goal
Add a durable, per-tenant Cloudflare coordination replica for revocation and edge replay claims, while retaining Supabase/PostgreSQL as the canonical append-only authority and transaction linearization point.

## Existing architecture to preserve
- PostgreSQL ada_revocation_epochs and ada_revocation_events are the canonical tenant-wide monotonic event history.
- ada_append_revocation_event assigns epochs under the tenant advisory lock.
- ada_consume_action_bundle_v3 takes the same lock and rejects incomplete/corrupt revocation history or consumers whose acknowledgements lag the canonical head.
- ada_revocation_consumers, ada_revocation_consumer_keys, the delivery outbox, attempts, and signed exact-epoch acknowledgements already implement the consumer lifecycle.
- RevocationPropagationWorker verifies the signed source event before calling a RevocationConsumer, verifies the consumer's EdDSA acknowledgement, then persists that acknowledgement against the leased outbox claim.
- ada_request_nonces and ada_action_execution_attempts remain authoritative durable replay/one-time execution controls.

## Chosen architecture
- One SQLite-backed Cloudflare Durable Object per tenant, routed deterministically by tenant ID.
- The object is an independently durable consumer projection, not a competing revocation authority. It accepts strictly consecutive events only, checks duplicate deliveries against the stored epoch/digest/link, maintains a subject revocation index, and signs the existing adae-revocation-ack/1 JWS profile.
- The Worker verifies service-to-edge HMAC requests over timestamp, method, exact path, and SHA-256 body digest. The source Python propagation worker verifies event JWS claims before sending; the HMAC protects the authenticated service-to-service hop. No Supabase service-role credential is placed in Cloudflare.
- The object emits short-lived Ed25519-signed status snapshots bound to tenant, consumer, applied epoch, latest event digest, chain digest, issued-at, expiry, and unique JTI. The caller must compare the snapshot to the expected canonical PostgreSQL head; a signature alone does not prove freshness.
- The same per-tenant object atomically stores action replay claims keyed by action JTI. A claim binds action digest and the already-created PostgreSQL execution-attempt ID. Exact retry by the same attempt is idempotent; any other attempt or digest for that JTI is rejected. PostgreSQL remains the final action/revocation linearization authority.
- The Python SDK implements RevocationConsumer so the existing outbox worker can deliver events and persist acknowledgements without changing its contract. It also exposes signed-status verification and a replay-claim API. ExecutionGateway invokes the optional replay gate only after its durable action receipt has been claimed and verified, but before any external adapter call. If configured, coordinator failure is fail-closed.

## Trust and failure invariants
1. Tenant routing and all stored rows are tenant-scoped; a tenant cannot inspect or mutate another tenant's object.
2. Epoch n is accepted only when n equals current_epoch + 1 and previous_epoch_digest equals current_head; a same-epoch identical retry is idempotent; conflict, gap, rollback, or fork fails closed.
3. A revoked digest remains in the durable projection; event history is append-only and never erased by later events.
4. Consumer acknowledgement signatures are Ed25519 JWS with the existing profile and exact event/epoch binding; the public key must be registered in ada_revocation_consumer_keys.
5. Status JWS expires after at most 5 seconds by default and is rejected if future-dated, expired, mismatched to the trusted tenant/consumer/key, or behind the independently queried PostgreSQL head.
6. Replay claim JTI is unique per tenant. Repeated calls by the same database execution-attempt ID and same action digest return the same claim identity; conflicting attempts/digests are rejected. The claim is not released after an indeterminate external effect.
7. HMAC secrets and Ed25519 private key material are Worker secrets / host secrets, never committed to source, Wrangler plaintext variables, logs, or test artifacts.
8. If the Durable Object/Worker is unavailable, configured protected execution does not call the external adapter. Existing Postgres checks remain independently enforced.
9. Cloudflare is a derived consumer and coordination tier; rebuilding a Durable Object from the ordered Supabase outbox/event history is supported.
10. The existing Access edge proxy keeps its current route and identity boundaries. Network identity remains separate from application principal/authority.

## Files
- cloudflare/adae-trust-coordinator/src/worker.mjs: authenticated routes, tenant DO, HMAC/JWS helpers.
- cloudflare/adae-trust-coordinator/wrangler.jsonc, package.json, vitest.config.mjs: SQLite DO deployment/test configuration.
- cloudflare/adae-trust-coordinator/test/worker.test.mjs: runtime tests for sequence, tenant isolation, restart persistence, idempotence, replay races, HMAC, signature and expiry.
- src/ada_ledger/cloudflare_trust.py: async Python integration client and signed proof verifiers.
- src/ada_ledger/execution.py: optional fail-closed replay guard after durable receipt validation.
- src/ada_ledger/host_runtime.py: opt-in deployment wiring and secure settings validation.
- tests/test_cloudflare_trust.py, tests/test_execution.py: Python SDK and gateway integration tests.
- scripts/generate_cloudflare_trust_key.py: offline Ed25519 key generation for Worker secret + public registration JWK.
- scripts/register_cloudflare_revocation_consumer.py: operator-authorized registration using the existing ledger API.
- docs/hardening/2026-12-02-distributed-trust-runtime-v1.md: runbook, threat boundaries, rebuild/recovery, and operations.

## Explicit non-goals
- No new duplicate revocation tables in Supabase.
- No Cloudflare service-role access to Supabase.
- No production Worker deployment, production secrets, or live tenant test data as part of local implementation validation.
- No claim of global linearizability across all tenants or between Cloudflare and PostgreSQL; Postgres remains the cross-system final commit gate.
- No proof of legal liability solely from a cryptographic receipt; existing responsibility bindings remain evidence of agreed responsibility, not a legal adjudication.
