# SPDX-License-Identifier: Apache-2.0

# Delegation chain per-check outcomes (draft)

## Status

This is a draft. It is non-normative. The expectations live in `src/adae_conformance/delegation_chain_v1_checks.json`.

The profile now has 31 vectors. DEL-030 and DEL-031 are new. DEL-001 and DEL-002 still expect accept. The reference target now charges their ceilings in an in-memory ledger. A stateless verifier must reject them. See [Unenforceable ceilings](#unenforceable-ceilings-neg-13). No accept or reject decision changed.

The shape follows the discussion in cosai-oasis/ws4-secure-design-agentic-systems#410. It reuses the proved or unproved or false shape from cosai-oasis/ws4-secure-design-agentic-systems#99. It adds not_evaluated for a check that did not run.

## Why

Today a vector expects only accept or reject. A missing input and a scope escalation both read as reject. An outside verifier cannot tell which condition occurred. Execution blocks in both cases. The evidence should still say why.

## Outcomes

| Outcome | Meaning |
|---|---|
| proved | The check ran and its condition holds. |
| false | The check ran on complete input and its condition does not hold. |
| unproved | The check could not establish its condition. An input or observation is missing. The report names it. |
| not_evaluated | The check did not run because an earlier check blocked. It is not a second failure. |

## Rules

1. valid stays a boolean. It is true only when every check is proved.
2. A reject vector names one first_blocking_check and its outcome.
3. Every other check must read proved or not_evaluated. Evaluation order is not prescribed.
4. A check with no recorded outcome is a harness error. It is never a pass. The absence of an observation is itself an event to record.

## Checks

| Check | Condition |
|---|---|
| envelope_schema | Supported version and exact field set. Arrays are non-empty and unique. Delegated keys are public only. |
| authority_path | Trusted root principal and root signer. Each child binds the exact parent digest. Each child is issued by the parent delegatee with the delegated key. |
| signature | Each signature verifies against the key the authority path selects. |
| chain_graph | Unique delegation ids. No repeated or self-delegating principal. Chain fits the configured depth. |
| validity_window | Each delegation is valid at the evaluation time. |
| request_coverage | Every hop covers the requested audience and action and resource. |
| scope_containment | Each child narrows or keeps every authority ceiling of its parent. |
| ceiling_enforcement | A stateful ledger charges the max_calls and max_spend_minor ceilings of every hop for this request. |

## Mapping of the published vectors

| Vectors | First blocking check | Outcome |
|---|---|---|
| DEL-001 and DEL-002 | none. Valid when a ledger charges the ceilings | all proved |
| DEL-003 and DEL-004 and DEL-007 and DEL-008 | signature | false |
| DEL-005 and DEL-006 | authority_path | false |
| DEL-009 to DEL-017 | scope_containment | false |
| DEL-018 to DEL-020 and DEL-030 | request_coverage | false |
| DEL-021 and DEL-022 and DEL-029 | chain_graph | false |
| DEL-023 and DEL-024 | validity_window | false |
| DEL-025 to DEL-028 and DEL-031 | envelope_schema | false |

The test `tests/test_delegation_check_expectations.py` runs the reference verifier on every probe. It maps the rejection reason to a check. It fails if the mapping drifts from the file.

A stateless verifier reads DEL-001 and DEL-002 unproved at ceiling_enforcement. RT-001 and RT-005 in the runtime profile also read unproved. DEL-004 swaps the trusted key under the same key id. A verifier cannot tell it apart from a forged signature. So it reads signature false.

## Unenforceable ceilings (NEG-13)

max_calls and max_spend_minor are cumulative ceilings. Only a stateful ledger can charge them. ADAE charges them in the acceptance transaction. A stateless verifier has no ledger. It used to accept a chain whose ceilings it could not enforce.

draft-ezell-wimse-delegation-interop-profile-01 row NEG-13 says a stateless verifier must fail with unenforceable_constraint. `verify_delegation_chain` now takes `stateless=True`. With it an otherwise valid chain raises `UnenforceableConstraintError`. That error is a `DelegationChainError`, so every caller still fails closed. Ledger-backed callers keep the default. Their behavior does not change.

The conformance reference target is not stateless. It builds a fresh in-memory ledger for each vector. It verifies with the default mode. It then charges one call at every hop. It accepts only when every hop has room. So DEL-001 and DEL-002 expect accept.

A stateless verifier must return unproved or reject for ceilings it cannot enforce. Tests show that DEL-001 and DEL-002 raise `UnenforceableConstraintError` with `stateless=True`.

The corpus has 2 accept vectors and 29 reject vectors. A target that rejects every vector fails exactly DEL-001 and DEL-002. A test checks this.

The Go verifier is not changed in this draft. It reads its own vectors in `conformance/vectors`.

## New vectors

| Id | Case | First blocking check | Outcome |
|---|---|---|---|
| DEL-030 | The child sets max_hops to its own hop. Its delegatee redelegates anyway. | request_coverage | false |
| DEL-031 | A payload repeats the max_calls member with the signed value | envelope_schema | false |

ADAE has no allow_redelegation flag. A parent forbids redelegation by setting max_hops to its own hop. The verifier reports the grandchild as a hop that is not authorized. The draft code is redelegation_disallowed.

DEL-031 sends the chain as raw JSON text in `chain_json`. A parsed mapping cannot hold a duplicate member. Both copies carry the signed value. A lenient parser would accept the chain, so the duplicate is the only fault. The draft code is invalid_delegation_chain.

DEL-030 changes two hops. The builder links the grandchild to the new child digest. Every other mutated vector keeps fresh parent digests through `_refresh_parent_digests`.

## Proposed vectors

These are not built into the corpus.

| Id | Case | Check | Outcome | Missing input |
|---|---|---|---|---|
| DEL-P01 | Child presented without its parent envelope | authority_path | unproved | parent envelope |
| DEL-P02 | Root signer key id absent from the trust bundle | authority_path | unproved | trusted root key |

DEL-P02 already reads unproved in the reference verifier. A test builds it locally. DEL-P01 does not. The reference verifier reports it as a hop sequence error today. Building it needs a verifier change.

## Runtime enforcement vectors (draft)

The outage case was proposed as RT-P01. It is now built as RT-001 in a separate runtime profile. That profile is not part of the static chain profile. RT-004 to RT-006 add three lifecycle cases from draft-ezell-wimse-delegation-interop-profile-01 section 3.4. The expectations live in `src/adae_conformance/runtime_enforcement_v0_checks.json`.

| Id | Case | First blocking check | Outcome | Executed |
|---|---|---|---|---|
| RT-001 | Replay coordinator unavailable during a run | runtime_enforcement | unproved | no |
| RT-002 | Replay coordinator rejects a second claim | runtime_enforcement | false | no |
| RT-003 | Replay coordinator grants the claim | none | all proved | once |
| RT-004 | Retry while the original claim is in flight | one_time_claim | false | no for the retry |
| RT-005 | Adapter timeout with reconciliation unavailable | effect | unproved | unknown |
| RT-006 | Replay after success | one_time_claim | false | no for the replay |

The checks run in order. one_time_claim then receipt_verification then runtime_enforcement then effect. A check after the first blocking check reads not_evaluated. one_time_claim is new. It reads proved in RT-001 to RT-003. Their behavior and their first blocking checks do not change.

Reason codes are existing codes. RT-004 and RT-006 use replay. That is the ledger's existing adae:replay refusal. The in-process ledger raises ReplayDetected. RT-005 uses executor_outcome_unknown.

| Id | ADAE reading | Draft expectation |
|---|---|---|
| RT-004 | replay. The original attempt stays claimed and runs once. | 409 operation_in_flight. The record stays IN_FLIGHT. |
| RT-005 | executor_outcome_unknown. The attempt is persisted as indeterminate. A later claim reads replay. | 503 with Retry-After. The record stays IN_FLIGHT. AMBIGUOUS is not persisted. |
| RT-006 | replay. The attempt stays succeeded. No cached receipt is returned. | 403 grant_replayed |

RT-004 and RT-006 read the same. ADAE cannot tell an in-flight retry from a replay after success. RT-005 reads the same whether the timeout came before or after the downstream effect. executed is null because the gateway cannot know. It fails closed. An operator reconciles with the stored idempotency key.

### Open design decision for RT-001

The draft expects a retryable 503 when the outcome service is unavailable. ADAE records RT-001 as failed and burns the receipt. The caller needs a new receipt. This change keeps RT-001 as it is. Whether ADAE should keep the receipt claimable after a known pre-dispatch outage is an open design decision.

Before this change the gateway recorded one reason code for both an outage and a rejection. Both read distributed_replay_claim_rejected. The gateway now records replay_coordinator_unavailable when the coordinator gives no decision. It still fails closed. No effect runs in either case.

The test `tests/test_runtime_enforcement_expectations.py` drives the gateway with each coordinator behavior and each lifecycle case. It derives each outcome from the reason code the gateway records or from the ledger's claim refusal. It never derives it from the injected fault. An unmapped reason code is a harness error and never a pass.

Limits. The runtime profile is simulated in process. No network fault is injected. The in-flight retry holds the adapter on an event in the same process. Only the replay coordinator and the in-process ledger claim are covered. Other enforcement dependencies are out of scope for now.

## Limits

This draft says nothing about receipts after the call. A receipt proves what was authorized. It does not prove what happened. A record of an effect joins to its authorization only when it cites the decision id and the scope and the validity window. That belongs in a separate receipt profile.

draft-ezell-wimse-delegation-interop-profile-01 is an individual draft. It is not adopted by the WIMSE working group. ADAE is alpha. No independent audit.
