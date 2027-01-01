# Revocation delivery and atomic freshness enforcement v1

This profile defines the signed acknowledgement and fail-closed freshness contract over durable revocation events. The later `docs/revocation-outbox-v1.md` extends it with registered consumers, durable per-consumer queue rows, leases, retry/backoff, dead letters and operational health. Action acceptance fails closed when a workload has not applied every currently durable revocation epoch.

## Signed consumer acknowledgement

`create_revocation_ack_jws` creates a compact EdDSA JWS with protected header `typ=adae-revocation-ack+jws` and `alg=EdDSA`. Its exact payload fields are `profile=adae-revocation-ack/1`, `tenant_id`, `consumer_id`, `event_digest`, `consumer_epoch`, `issued_at`, and `jti`.

`verify_revocation_ack_jws` checks the exact header and payload field sets, the trusted consumer Ed25519 key, signature, tenant, consumer, event digest, exact event epoch, issued-at clock skew, and maximum age. No `kid` from the token is trusted on its own: the caller must supply an independently authenticated `trusted_consumer_keys` mapping.

Migration `202611300003_revocation_ack_exact_epoch.sql` strengthens the acknowledgement trigger so an event's acknowledgement must carry that event's exact epoch. A consumer cannot acknowledge event 1 while claiming that it has already applied event 2.

## Delivery coordinator contract

`RevocationPropagationWorker` is an explicitly invoked coordinator, not a background daemon or a message-bus implementation. The host supplies a `PostgresLedger`-compatible durable ledger, uniquely identified consumer adapters, trusted acknowledgement public keys, and an `event_verifier` that independently validates the revocation event JWS, issuer authority, tenant, scope, and effective time against the tenant's current trusted revocation-authority state.

For each consumer, the worker reads pending events in ascending epoch order, checks verified event claims against the durable row, calls `deliver_revocation(event)`, verifies the returned acknowledgement JWS, and only then appends the acknowledgement. A consumer must durably apply events idempotently by `(tenant_id, event_digest)` before signing its acknowledgement. If delivery, verification, or persistence fails, the worker stops that invocation; a later invocation can safely redeliver because consumers are required to be idempotent.

The worker never manufactures a successful acknowledgement, silently skips an event, or treats transport acceptance as durable application. `ConsumerDeliveryResult.is_fresh` is an operational result only; action authorization does not trust that result object.

## Freshness model

`PostgresLedger.get_revocation_freshness` reads the durable epoch head, event count, previous-digest chain, earliest unacknowledged event, and database check time in one statement. The acknowledged watermark is the contiguous prefix before the earliest missing acknowledgement. An acknowledgement for epoch 2 does not advance the prefix while epoch 1 is unacknowledged.

`RevocationFreshnessStatus.assert_fresh` rejects a consumer watermark below or above the durable head, incomplete or inconsistent epoch/event history, a missing or malformed head digest, a database check timestamp outside allowed clock skew, and a cached result whose age is equal to or greater than the configured maximum age. Freshness is the half-open interval `0 <= age < max`. The normal signed request entrypoint uses a five-second preflight age.

Every freshness failure raises `RevocationFreshnessError`, fails closed and carries `outcome_class = "availability"`. Its `reason_code` is one of three distinct values. `revocation_stale` means the status age reached the maximum or the consumer lags the durable head. `revocation_unreachable` means the status is stale and the caller reported that its refresh source was unreachable (`refresh_reachable=False`). It takes precedence over `revocation_stale`. `status_unknown` means the status is missing, malformed, future-dated or internally inconsistent. The subclasses `RevocationStatusStaleError` and `RevocationStatusUnreachableError` carry the first two codes. The existing decision reasons in the enterprise authorization path are unchanged. This is a fast rejection path, not the final race barrier.

## Atomic action/revocation linearization

Migration `202611300004_atomic_revocation_action_linearization.sql` adds `ada_consume_action_bundle_v3`. Both `ada_append_revocation_event` and `ada_consume_action_bundle_v3` acquire the same tenant-scoped PostgreSQL transaction advisory lock:

`hashtextextended(tenant_id::text || ':ada-revocation-epoch', 0)`

While holding the lock, the action function verifies that the tenant's epoch sequence is contiguous, each epoch has its corresponding event, the previous-digest links are valid, and this exact `consumer_id` has an acknowledgement for every current event at the event's exact epoch. It then rechecks the signed nonce expiry and workload SVID expiry/identity evidence after lock acquisition. Only after these checks can it insert the nonce, action receipts, budget updates, and verification evidence.

The runtime derives `consumer_id` from the JWT-SVID verified against the tenant-authenticated SPIFFE bundle. The `spiffe_identity` evidence passed to the transaction must match that exact ID, include a single service audience, and remain unexpired at the transaction linearization point. The low-level `consume_bundle` API therefore requires an explicit consumer ID and verified identity evidence; do not accept a caller-supplied identity string as proof of authentication.

This establishes a database ordering guarantee: an action that holds the lock and commits is ordered before a later revocation append; an action that acquires the lock after that append must see the new epoch and cannot commit until its consumer has durably applied and acknowledged it. This does not prove that an external consumer is trustworthy: the application must verify acknowledgement signatures and control the consumer-key registry before writing acknowledgement rows.

`service_role` is granted execution of v3. Its execution grant for v2 is revoked by migration 004, so the runtime path cannot bypass the freshness gate by calling the prior function.

## Security and deployment limits

- PostgreSQL stores signed revocation and acknowledgement evidence but does not verify those JWS signatures. The trusted worker verifies both before persistence.
- The consumer registry, public-key records, leases, retries/backoff, dead-letter state and queue-health query are implemented by migration 005. Tenant-admin authorization for registration, outbound transports, scheduling/supervision, alerting and service-level objectives remain host-application responsibilities.
- No consumer daemon, external broker, independently operated witness, checkpoint gossip network, or production revocation service is deployed by this library change.
- The code and migrations were exercised against disposable PostgreSQL. No migration was applied to the connected Supabase project or a production database.
- The Merkle witness implementation remains a reference implementation; witness independence and external anchoring are not established by storing witness rows.

## Migration order

Apply the existing database baseline, then:

1. `202611300001_shared_postgres_ledger_v2.sql`
2. `202611300002_distributed_delegation_revocation_transparency.sql`
3. `202611300003_revocation_ack_exact_epoch.sql`
4. `202611300004_atomic_revocation_action_linearization.sql`
5. `202611300005_revocation_consumer_outbox_v1.sql`

The last two migrations depend on the distributed evidence tables and revocation epoch RPC from migration 002. Rollback is intentionally separate and requires explicit destructive-operation approval.

### Cache age compatibility

A timestamp ahead of the verifier by at most the configured skew has effective
age zero. Larger future offsets fail validation. A zero maximum permits no cached
status, including one with effective age zero. Go callers using a zero-valued
`MaxCacheAgeSeconds` must now pass an explicit positive value to enable reuse.
The profile adapter supplies five seconds. This boundary concerns status reads,
not the separate lifetime of a signed acknowledgement.
