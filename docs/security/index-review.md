# ADAE Supabase index-advisor review

**Project:** `xmqsatzatgzblfjmzexe`
**Observed:** 2026-12-02  01:49:57 UTC
**Source:** Supabase Performance Issues / advisor response (`unindexed_foreign_keys`, `unused_index`) plus read-only PostgreSQL catalog inspection.
**Scope:** Review only. No production DDL, index creation, index deletion, or migration was performed.

## Foreign-key index recommendations (15)

The catalog query compared each reported FK's ordered referencing columns with the leading key columns (`indnkeyatts`) of valid indexes on the same table. The advisor reports the following 15 constraints without a covering index. The database has insufficient representative production workload data to justify choosing index order/shape or estimating write/storage cost. Therefore each remains a workload-gated candidate, not an instruction to create an index.

| # | Advisor finding / FK constraint | Table | FK columns (ordered) | Existing covering index | Disposition | Evidence / next decision |
|---:|---|---|---|---|---|---|
| 1 | `ada_revocation_delivery_attempts_tenant_id_consumer_id_fkey` | `ada_revocation_delivery_attempts` | `tenant_id, consumer_id` | None | `candidate_needs_workload` | Live catalog reports no leading-column cover; require measured tenant/consumer lookup and parent delete/update plan |
| 2 | `ada_revocation_delivery_attempts_tenant_id_fkey` | `ada_revocation_delivery_attempts` | `tenant_id` | None | `candidate_needs_workload` | Live catalog reports no cover; assess tenant-scoped joins and parent key maintenance |
| 3 | `ada_revocation_events_tenant_id_epoch_event_digest_fkey` | `ada_revocation_events` | `tenant_id, epoch, event_digest` | None | `candidate_needs_workload` | Live catalog reports no cover; assess event-chain joins and referenced-key maintenance |
| 4 | `ada_trust_anchor_approvals_approver_id_fkey` | `ada_trust_anchor_approvals` | `approver_id` | None | `candidate_needs_workload` | Live catalog reports no cover; assess approver history and user deletion/update semantics |
| 5 | `ada_trust_anchor_approvals_trust_anchor_id_fkey` | `ada_trust_anchor_approvals` | `trust_anchor_id` | None | `candidate_needs_workload` | Live catalog reports no cover; assess anchor approval retrieval and parent key maintenance |
| 6 | `ada_trust_anchor_challenges_issued_by_fkey` | `ada_trust_anchor_challenges` | `issued_by` | None | `candidate_needs_workload` | Live catalog reports no cover; assess issuer lookup and user deletion/update semantics |
| 7 | `ada_trust_anchor_challenges_tenant_id_fkey` | `ada_trust_anchor_challenges` | `tenant_id` | None | `candidate_needs_workload` | Live catalog reports no cover; assess tenant-scoped challenge queries and parent key maintenance |
| 8 | `ada_trust_anchor_challenges_trust_anchor_id_fkey` | `ada_trust_anchor_challenges` | `trust_anchor_id` | None | `candidate_needs_workload` | Live catalog reports no cover; assess challenge-to-anchor lookup and parent key maintenance |
| 9 | `ada_trust_anchor_events_actor_user_id_fkey` | `ada_trust_anchor_events` | `actor_user_id` | None | `candidate_needs_workload` | Live catalog reports no cover; assess audit actor queries and user deletion/update semantics |
| 10 | `ada_trust_anchor_events_trust_anchor_id_fkey` | `ada_trust_anchor_events` | `trust_anchor_id` | None | `candidate_needs_workload` | Live catalog reports no cover; assess anchor event timeline and parent key maintenance |
| 11 | `ada_trust_anchor_proofs_trust_anchor_id_fkey` | `ada_trust_anchor_proofs` | `trust_anchor_id` | None | `candidate_needs_workload` | Live catalog reports no cover; assess proof-to-anchor lookup and parent key maintenance |
| 12 | `ada_trust_anchor_proofs_verified_by_fkey` | `ada_trust_anchor_proofs` | `verified_by` | None | `candidate_needs_workload` | Live catalog reports no cover; assess verifier history and user deletion/update semantics |
| 13 | `ada_trust_anchors_activated_by_fkey` | `ada_trust_anchors` | `activated_by` | None | `candidate_needs_workload` | Live catalog reports no cover; assess activation actor queries and user deletion/update semantics |
| 14 | `ada_trust_anchors_last_changed_by_fkey` | `ada_trust_anchors` | `last_changed_by` | None | `candidate_needs_workload` | Live catalog reports no cover; assess change actor queries and user deletion/update semantics |
| 15 | `ada_trust_anchors_rotation_from_fkey` | `ada_trust_anchors` | `rotation_from` | None | `candidate_needs_workload` | Live catalog reports no cover; assess trust-anchor rotation chain queries and parent key maintenance |

**Disposition summary:** 15 `candidate_needs_workload`; 0 `already_covered`; 0 `add_index_supported_by_plan`; 0 `not_applicable`.

### Evidence required before any index change

For each candidate, collect representative synthetic or customer-approved volume and the actual query patterns. Record the exact SQL and parameters, row counts/cardinality, table size, Postgres version, cache state, and concurrency. Capture `EXPLAIN (ANALYZE, BUFFERS)` before and after the proposed index on a disposable representative dataset. Compare read latency/buffer reads with insert/update/delete latency, WAL volume, index size, and vacuum impact. An index should be added only where the plan demonstrates a material benefit and the write/storage cost is accepted. No such before/after workload evidence was available during this review.

## Unused-index observations (37)

The advisor reports these indexes unused as of the observation time. This is not sufficient evidence to drop them: the project has little representative production activity, and infrequent recovery, revocation, cleanup, and administrative paths may not have executed. All 37 are retained pending a representative workload window and query-plan review.

| # | Index | Table | Disposition |
|---:|---|---|---|
| 1 | `ada_delegation_edges_parent_idx` | `ada_delegation_edges` | retain; workload evidence required |
| 2 | `ada_delegation_edges_child_idx` | `ada_delegation_edges` | retain; workload evidence required |
| 3 | `ada_hop_receipts_chain_idx` | `ada_hop_receipts` | retain; workload evidence required |
| 4 | `ada_responsibility_bindings_delegation_idx` | `ada_responsibility_bindings` | retain; workload evidence required |
| 5 | `ada_revocation_events_subject_idx` | `ada_revocation_events` | retain; workload evidence required |
| 6 | `ada_revocation_delivery_acks_consumer_idx` | `ada_revocation_delivery_acks` | retain; workload evidence required |
| 7 | `ada_witness_checkpoints_latest_idx` | `ada_witness_checkpoints` | retain; workload evidence required |
| 8 | `ada_revocation_outbox_due_idx` | `ada_revocation_delivery_outbox` | retain; workload evidence required |
| 9 | `ada_revocation_outbox_expired_lease_idx` | `ada_revocation_delivery_outbox` | retain; workload evidence required |
| 10 | `ada_revocation_outbox_dead_letter_idx` | `ada_revocation_delivery_outbox` | retain; workload evidence required |
| 11 | `ada_revocation_attempts_delivery_idx` | `ada_revocation_delivery_attempts` | retain; workload evidence required |
| 12 | `ada_accepted_actions_chain_idx` | `ada_accepted_actions` | retain; workload evidence required |
| 13 | `ada_accepted_actions_time_idx` | `ada_accepted_actions` | retain; workload evidence required |
| 14 | `ada_objects_subject_idx` | `ada_attestation_objects` | retain; workload evidence required |
| 15 | `ada_objects_issuer_idx` | `ada_attestation_objects` | retain; workload evidence required |
| 16 | `ada_objects_kind_time_idx` | `ada_attestation_objects` | retain; workload evidence required |
| 17 | `ada_objects_jti_idx` | `ada_attestation_objects` | retain; workload evidence required |
| 18 | `ada_audit_events_tenant_time_idx` | `ada_audit_events` | retain; workload evidence required |
| 19 | `ada_audit_events_actor_user_idx` | `ada_audit_events` | retain; workload evidence required |
| 20 | `ada_controller_metadata_origin_idx` | `ada_controller_metadata` | retain; workload evidence required |
| 21 | `ada_controller_policies_updated_by_idx` | `ada_controller_policies` | retain; workload evidence required |
| 22 | `ada_principal_policies_org_idx` | `ada_principal_policies` | retain; workload evidence required |
| 23 | `ada_principal_policies_updated_by_idx` | `ada_principal_policies` | retain; workload evidence required |
| 24 | `ada_request_nonces_expiry_idx` | `ada_request_nonces` | retain; workload evidence required |
| 25 | `ada_revocations_effective_idx` | `ada_revocations` | retain; workload evidence required |
| 26 | `ada_execution_events_action_idx` | `ada_action_execution_events` | retain; workload evidence required |
| 27 | `ada_memberships_user_idx` | `ada_tenant_memberships` | retain; workload evidence required |
| 28 | `ada_tenants_created_by_idx` | `ada_tenants` | retain; workload evidence required |
| 29 | `ada_trust_anchor_approvals_lookup_idx` | `ada_trust_anchor_approvals` | retain; workload evidence required |
| 30 | `ada_trust_anchor_challenges_expiry_idx` | `ada_trust_anchor_challenges` | retain; workload evidence required |
| 31 | `ada_trust_anchor_events_timeline_idx` | `ada_trust_anchor_events` | retain; workload evidence required |
| 32 | `ada_trust_anchors_subject_idx` | `ada_trust_anchors` | retain; workload evidence required |
| 33 | `ada_trust_anchors_added_by_idx` | `ada_trust_anchors` | retain; workload evidence required |
| 34 | `ada_verification_results_time_idx` | `ada_verification_results` | retain; workload evidence required |
| 35 | `ada_execution_attempts_status_idx` | `ada_action_execution_attempts` | retain; workload evidence required |
| 36 | `ada_tus_upload_checkpoints_lease_expiry_idx` | `ada_tus_upload_checkpoints` | retain; workload evidence required |
| 37 | `ada_tus_upload_checkpoints_updated_idx` | `ada_tus_upload_checkpoints` | retain; workload evidence required |

## Limits and follow-up

- Advisor findings are point-in-time observations; re-run them after a representative workload and before a future schema change.
- The index-coverage catalog query is read-only and compared ordered FK columns to valid index leading key columns. Included columns do not count as key-prefix coverage.
- No index DDL is recommended or included in this hardening PR.
- No claim is made that the current index set is optimal under unknown production traffic.
