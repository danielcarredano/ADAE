# SPDX-License-Identifier: Apache-2.0

# Delegation chain per-check outcomes (draft)

## Status

This is a draft. It is additive and non-normative. The 29 vectors in `adae.delegation-chain.v1` and their accept or reject decisions do not change. The expectations live in `src/adae_conformance/delegation_chain_v1_checks.json`.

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

## Mapping of the published vectors

| Vectors | First blocking check | Outcome |
|---|---|---|
| DEL-001 and DEL-002 | none | all proved |
| DEL-003 and DEL-004 and DEL-007 and DEL-008 | signature | false |
| DEL-005 and DEL-006 | authority_path | false |
| DEL-009 to DEL-017 | scope_containment | false |
| DEL-018 to DEL-020 | request_coverage | false |
| DEL-021 and DEL-022 and DEL-029 | chain_graph | false |
| DEL-023 and DEL-024 | validity_window | false |
| DEL-025 to DEL-028 | envelope_schema | false |

The test `tests/test_delegation_check_expectations.py` runs the reference verifier on every probe. It maps the rejection reason to a check. It fails if the mapping drifts from the file.

No published static vector reads unproved today. RT-001 in the runtime profile does. DEL-004 swaps the trusted key under the same key id. A verifier cannot tell it apart from a forged signature. So it reads signature false.

## Proposed vectors

These are not built into the corpus.

| Id | Case | Check | Outcome | Missing input |
|---|---|---|---|---|
| DEL-P01 | Child presented without its parent envelope | authority_path | unproved | parent envelope |
| DEL-P02 | Root signer key id absent from the trust bundle | authority_path | unproved | trusted root key |

DEL-P02 already reads unproved in the reference verifier. A test builds it locally. DEL-P01 does not. The reference verifier reports it as a hop sequence error today. Building it needs a verifier change.

## Runtime enforcement vectors (draft)

The outage case was proposed as RT-P01. It is now built as RT-001 in a separate runtime profile. It is not part of the static chain profile. The expectations live in `src/adae_conformance/runtime_enforcement_v0_checks.json`.

| Id | Case | First blocking check | Outcome | Executed |
|---|---|---|---|---|
| RT-001 | Replay coordinator unavailable during a run | runtime_enforcement | unproved | no |
| RT-002 | Replay coordinator rejects a second claim | runtime_enforcement | false | no |
| RT-003 | Replay coordinator grants the claim | none | all proved | once |

The checks run in order. receipt_verification then runtime_enforcement then effect. A check after the first blocking check reads not_evaluated.

Before this change the gateway recorded one reason code for both an outage and a rejection. Both read distributed_replay_claim_rejected. The gateway now records replay_coordinator_unavailable when the coordinator gives no decision. It still fails closed. No effect runs in either case.

The test `tests/test_runtime_enforcement_expectations.py` drives the gateway with each coordinator behavior. It derives each outcome from the reason code the gateway records. It never derives it from the injected fault. An unmapped reason code is a harness error and never a pass.

Limits. The outage is simulated in process. No network fault is injected. Only the replay coordinator is covered. Other enforcement dependencies are out of scope for now.

## Limits

This draft says nothing about receipts after the call. A receipt proves what was authorized. It does not prove what happened. A record of an effect joins to its authorization only when it cites the decision id and the scope and the validity window. That belongs in a separate receipt profile.

Alpha. No independent audit.
