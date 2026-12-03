# H2 / M4 / M7 — one hardened, fail-closed request path

Status: implemented in 0.18.0 (`src/ada_ledger/request_path.py`,
`PostgresLedger.accept_request`, migrations `20261202000200`, `20261202000900`,
`20261202000950`).

## Problem (0.17)

* `verify_and_consume_http_bundle` → `_consume_signed_bundle` → `consume_bundle`
  → `ada_consume_action_bundle_v3` authenticated the *caller* but accepted
  caller-built `delegations` (`{delegation_digest, max_calls, max_spend_minor}`)
  as data: no chain signature check, no delegation revocation check.
* v3 "persisted signed ceilings on first use" from that unverified input, so any
  `service_role` caller could record actions against arbitrary digests with
  unlimited ceilings, or pre-register a victim digest with wrong ceilings
  (ceiling-poisoning DoS).
* Execution (`ada_claim_action_execution_v1`) never re-checked delegation
  expiry or receipt age (M4).
* `amount_minor` `'0.4'` was silently truncated to `0` (M7).

## Design

There is exactly one acceptance implementation:

```
MCP authorize_action ─┐
HTTP RFC 9421 bundle ─┼─► PostgresLedger.accept_request ─► _accept_verified ─► ada_accept_action_v4
consume_bundle /      │     (verify chain vs tenant root keys,      (single DB txn under the
consume_authorized_ ──┘      derive subjects, strict amount)          tenant revocation lock)
```

`consume_bundle`, `consume_authorized_action` and
`verify_and_consume_http_bundle` are thin adapters; their 0.17 parameters
`delegations` / `revoked_digests` / `evidence` are removed and they require the
signed envelopes (`delegation_chain`) plus a revocation epoch claim.
`_accept_verified` is private.

### What Python proves

* Root keys are resolved per tenant and per root issuer (active, thumbprint
  re-checked); `verify_delegation_chain` verifies every Ed25519 signature,
  parent binding and attenuation rule for the exact action/resource/audience at
  request time.
* The amount is a strict non-negative integer; currency must equal the signed
  chain currency.
* The revocation dependency set is derived (see design note 03).

### What PostgreSQL re-derives (does not trust the caller)

`ada_accept_action_v4(p_request jsonb)` is `SECURITY DEFINER`,
`search_path = pg_catalog, pg_temp`, `EXECUTE` for `service_role` only.

* `delegation_digest = sha256(JCS envelope bytes)` is recomputed for every hop.
  Ceilings, currency, validity, hop index, parent linkage and attenuation are
  read from those signed bytes. Because the digest commits to the signed
  envelope, a caller cannot bind different ceilings to a real delegation digest
  (preimage resistance). PostgreSQL cannot verify Ed25519; that is Python's job.
* Call/spend ceilings are enforced from the signed payloads only. A usage row
  pre-registered by the legacy path with wrong ceilings is inert.
* Terminal binding: `agent_id` = terminal delegatee; action/resource/audience
  must be inside the terminal delegation.
* Strict `amount_minor`: JSON integer `^(0|[1-9][0-9]{0,23})$`; `0.4`, `-1`,
  `1.5`, `"5"`, `true` are rejected (`adae:invalid_amount`). v3 is patched the
  same way for the rollout window.
* Delegation validity window (`max(not_before)`, `min(expires_at)`), revocation
  of every subject, consumer acknowledgement prefix and the per-request epoch.
* `ada_action_receipt_bindings` records the chain digests, subject set,
  validity window, `execute_before = min(accepted_at + execute_within_seconds,
  delegation_not_after)` and accepted epoch.

### Execution edge (M4)

`ada_claim_action_execution_v1` (same signature) now requires a receipt binding
(legacy v3 receipts are refused: `adae:receipt_not_hardened`), rechecks
`delegation_not_after` and `execute_before`, and re-runs revocation over the
stored subject set plus the executor's principal digest, all under the tenant
revocation lock.

### Stable denial reasons

SQL raises `adae:<reason> …`; `LedgerRejected.reason` / `RequestDenied.reason`
carry the code (`chain_digest_mismatch`, `attenuation_violation`,
`terminal_binding`, `scope_violation`, `invalid_amount`, `delegation_expired`,
`revoked`, `revocation_epoch_required|gap|stale`, `consumer_revocation_stale`,
`call_ceiling_exceeded`, `spend_ceiling_exceeded`, `receipt_not_hardened`,
`execution_window_elapsed`, …). The MCP backend surfaces them as the decision
reason.

## Rollout

1. Apply `20261202000100`–`20261202000900` (additive).
2. Deploy the 0.18.0 runtime (only calls v4).
3. Apply `20261202000950`, which revokes `EXECUTE` on v3 from `service_role`.

## Residual risk

* A holder of the database `service_role` credential can still call v4 with a
  self-made chain whose root key it does not hold; v4 cannot verify Ed25519.
  Such a chain is never produced by the runtime (which verifies signatures),
  and its digests cannot collide with real delegations. Compromise of the DB
  credential remains a trust-boundary breach (see the threat model).
* Usage counters on a digest pre-registered via v3 before step 3 may have been
  inflated by an attacker with `service_role`; they can only make the budget
  smaller (DoS), never larger.
