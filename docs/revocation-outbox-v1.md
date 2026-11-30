# Durable revocation consumer outbox v1

Migration `202611300005_revocation_consumer_outbox_v1.sql` adds a tenant-scoped consumer registry and a durable work item for every revocation-event/consumer pair. It builds on the signed acknowledgement and atomic action/revocation protocol in `docs/revocation-delivery-v1.md`.

## Consumer registration and key lifecycle

`PostgresLedger.register_revocation_consumer` registers a `(tenant_id, consumer_id)` identity and one public-only Ed25519 acknowledgement JWK. The adapter loads and validates the JWK, computes its RFC 7638 thumbprint, and PostgreSQL rejects private `d` material, a non-Ed25519 key, a mismatched `kid`, or a key ID that is already bound to another thumbprint. A consumer can have multiple key IDs during rotation. `get_active_revocation_consumer_keys` rechecks each stored thumbprint before using it to verify a receipt.

Registration is a backend administrative operation, not a self-service trust decision. The host application must authorize the tenant administrator and perform any required proof-of-control or approval workflow before calling the service-role registration method. The migration does not decide who is allowed to register a production consumer. Consumers can be suspended or revoked; keys can be activated, retired or revoked. Suspension is reversible and reactivation backfills missed events. Revocation is terminal for both consumer IDs and key IDs; register a new consumer/key identity rather than reactivating a revoked identity.

## Durable fan-out and ordering

An `AFTER INSERT` trigger on `ada_revocation_events` enqueues a pending row for each currently active consumer in the same transaction as the revocation. New consumer registration and consumer reactivation backfill historical events. Existing acknowledgements are preserved as delivered during backfill, avoiding unnecessary replay.

The outbox claim RPC uses `FOR UPDATE SKIP LOCKED`, assigns a bounded worker lease and increments the attempt count atomically. It also enforces a strict per-consumer epoch barrier: a later event cannot be claimed while any earlier event is pending, in flight, retrying or dead-lettered. Consumers may run concurrently with one another, but a single consumer observes revocation events in order. The Python worker claims one event at a time and claims the next event only after the current acknowledgement has been verified and persisted.

Expired leases are eligible for recovery. If the maximum attempt count has already been consumed, an expired lease transitions directly to dead-letter and records a `lease_expired` attempt outcome; it does not grant an extra attempt. Completion verifies that the worker still owns an unexpired lease and atomically inserts the exact-epoch acknowledgement, marks the outbox row delivered, and appends a delivery-attempt record. The old direct acknowledgement insert path is disabled in `PostgresLedger` and its `service_role` table INSERT grant is revoked.

## Retry, dead-letter and operations

The worker applies exponential backoff with jitter, starting near one second and capped at one day. The default maximum is 12 delivery attempts. Failure records contain a normalized error code and a SHA-256 digest for operator correlation, not raw exception text. Exhausted deliveries enter `dead_letter`; they block later epochs for that consumer and keep action acceptance fail-closed. An authorized backend operator must explicitly requeue a dead letter. Requeue resets the attempt counter while preserving the prior append-only attempt history and records the operator identity.

`PostgresLedger.get_revocation_delivery_health` returns pending, in-flight, expired-lease, delivered and dead-letter counts, plus oldest pending time, next due time and the database check timestamp. This is the base for dashboards and alerts; alert thresholds, paging channels, service objectives and audit retention remain host-application policy.

## Supervised async runtime

`RevocationWorkerService` provides the host-process polling loop for one or more tenant-scoped `RevocationPropagationWorker` instances. It uses bounded concurrency across tenants, stable worker identity for lease ownership, isolates top-level errors by tenant, and returns only normalized error codes and digests in its cycle results. The optional `on_cycle` callback can export queue outcomes to the host's metrics/logging system. `run_forever` is controlled by a host-owned `asyncio.Event`; setting that event stops polling cleanly, after which the host can close its ledger pools.

```python
import asyncio
from ada_ledger import RevocationPropagationWorker, RevocationWorkerService

stop = asyncio.Event()
worker = RevocationPropagationWorker(
    ledger=tenant_ledger,
    consumers=tenant_consumer_transports,
    event_verifier=verify_revocation_event_for_tenant,
)
service = RevocationWorkerService(
    tenant_workers={tenant_id: worker},
    worker_id=process_instance_id,
    max_concurrent_tenants=8,
)
task = asyncio.create_task(service.run_forever(stop_event=stop, on_cycle=publish_metrics))
# On application shutdown: stop.set(); await task; then close tenant_ledger.
```

The service does not create a detached task, own the process lifecycle, or enumerate tenants globally. The host must provide the tenant list, tenant-scoped ledgers, consumer transports, revocation-authority verifier, supervisor, and shutdown hook. For multiple tenants, construct one configured worker per tenant and pass the mapping to the service. The runtime deliberately does not create outbound network endpoints from database strings, which keeps SSRF and endpoint-authorization policy in the host application.

## Privilege boundary

The four new tables enable RLS and membership-scoped authenticated reads. `service_role` has SELECT on the registry/outbox/attempt tables, but no direct INSERT, UPDATE or DELETE. The queue, attempt log, consumer registry and acknowledgement rows are mutated only through the narrow `SECURITY DEFINER` functions granted to `service_role`. Attempt history is append-only. Outbox state is intentionally mutable only through those functions.

## Deployment limits

This release supplies the schema, worker coordinator, supervised async polling primitive, Postgres adapter and durable retry/health state. It does not deploy a continuously running process, queue broker, HTTP/gRPC transport, consumer endpoint registry, scheduler, alerting integration or production consumer. The deployment operator must supply tenant/consumer transport adapters, a scheduler/supervisor that owns `RevocationWorkerService.run_forever`, and must authorize consumer registration out of band. No migration was applied to the connected Supabase project or to a production database.

## Migration order

Apply migrations `202611300001` through `202611300005` in numeric order after the approved baseline in a disposable environment first. Migration 005 depends on the event and acknowledgement tables from migration 002, exact-epoch enforcement from 003, and the action/revocation ordering function from 004. No destructive rollback is included.
