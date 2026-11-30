# Distributed delegation, revocation, and transparency persistence v1

This migration adds eight tenant-scoped, append-only evidence tables without changing the existing ADAE ledger or trust-anchor tables:

- `ada_delegation_edges` stores parent/child delegation graph relationships.
- `ada_hop_receipts` stores per-hop network/application identity binding evidence.
- `ada_responsibility_bindings` stores the delegator statement and delegatee acceptance digests, key IDs, terms, and exact compact JWS values.
- `ada_revocation_epochs` and `ada_revocation_events` store a monotonic per-tenant revocation sequence and its signed events.
- `ada_revocation_delivery_acks` stores consumer-signed propagation acknowledgements. Migration 003 requires each acknowledgement to cover the exact event epoch, preventing a later epoch from hiding an earlier gap. Migration 005 adds the registered-consumer key registry, per-consumer delivery outbox, and append-only attempt history.
- `ada_merkle_leaves` stores tenant-scoped transparency leaves.
- `ada_witness_checkpoints` stores witness signatures over tree checkpoints.

## Transaction and trust boundaries

`ada_append_revocation_event` serializes epoch assignment with a per-tenant transaction advisory lock. The caller supplies the last epoch it observed; stale writers receive SQLSTATE `40001` and must re-read before retrying. The RPC appends the epoch and event in one transaction. The RPC does **not** verify the JWS: the trusted application must verify the revocation signature, issuer authority, tenant binding, and effective-time policy before calling it.

All eight tables enable RLS. Authenticated tenant members receive read-only access through the existing `ada_tenant_memberships` membership relation. `service_role` receives SELECT and INSERT for evidence tables; direct INSERT is withheld from the epoch/event pair and those rows are written only through the serialized RPC. UPDATE and DELETE are blocked by append-only triggers and are not granted. The migration does not grant TRUNCATE.

## Constraints and operational behavior

- Every row carries `tenant_id` and references `ada_tenants`.
- Digest fields use lowercase 64-character SHA-256 hex encodings.
- Uniqueness constraints prevent duplicate edges, hop positions, receipt digests, responsibility acceptances, event epochs, consumer acknowledgements, leaf positions, and per-witness checkpoints.
- Merkle leaf `tree_size` is constrained to `leaf_index + 1` for the append record represented by that row.
- Revocation event/epoch rows are linked by a tenant/epoch/event-digest foreign key.
- Independent witness operation, checkpoint gossip, external durable storage, network transport and a continuously running worker service are not deployed. The durable consumer outbox, retries, dead letters and queue-health query are implemented by migration 005; see `docs/revocation-delivery-v1.md` and `docs/revocation-outbox-v1.md`.

## Apply and rollback

Apply only after the existing baseline and `202611300001_shared_postgres_ledger_v2.sql` have been installed in a disposable test database, then apply migrations 003, 004 and 005 in order. The exported current-state baseline contains PostgreSQL 17 `GRANT MAINTAIN` statements and therefore requires PostgreSQL 17+ for an unmodified full replay. Do not run these migrations against the connected Supabase project as part of this work. The migrations are additive; rollback is a separate, explicitly approved destructive operation and is intentionally not included.
