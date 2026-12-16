# ADAE Commit Record v1 (`adae-commit/1`)

**Status:** Alpha. Draft profile. The format and the vectors may change.
**Code:** `src/ada_ledger/commit_record.py`
**Schema:** `schemas/commit-record-v1.schema.json`
**Vectors:** the five shared commit-record vectors in w3c-cg/agent-identity#8 (see section 5)
**Tracking:** danielcarredano/ADAE#51

## 1. Why this exists

ADAE judges a delegation chain and its revocation state at the time the enforcement point receives an action. That is the receipt time. ADAE has no record of when the effect was committed. A call can be received before a hop is revoked while the effect is committed after it. At receipt ADAE allows that call. Nothing in ADAE could show that the commit came after the revocation.

The AMEP delegation-continuity vectors (w3c-cg/agent-identity#8) exposed this gap in four cases. They are `revoked-between-claim-and-commit` and `middle-hop-revoked` and their `-acceptance-only` twins. This profile adds evidence from the party that committed the effect. It does not change receipt-time enforcement. It does not change `adae-delegation/1` or `adae-delegation/2`.

## 2. The record

A commit record is an envelope with exactly two members:

- `payload`: the signed payload below.
- `signature`: canonical unpadded base64url Ed25519 signature over the RFC 8785 JCS bytes of `payload`.

This is the same signing and canonicalization convention as `adae-delegation/1`. The envelope digest is the lowercase hex SHA-256 of JCS of the complete envelope including its signature.

| Member | Meaning |
|---|---|
| `version` | Must be `adae-commit/1`. |
| `id` | Identifier of this commit record. |
| `chain_digests` | Root first. One digest per hop. Each is the digest of the complete signed delegation envelope. Works for v1 and v2 hops. |
| `invocation_digest` | Lowercase SHA-256 hex of the invocation the effect carries out. |
| `effect_id` | Identifier of the effect at the committing party. |
| `action` | The action that was committed. |
| `resource` | The resource the effect touched. |
| `outcome` | Must be `committed`. Other outcomes are reserved. |
| `committer` | Identity of the committing party. This is the resource server and not the agent. |
| `committer_key_id` | Key id of the committing party's signing key. |
| `committed_at_ms` | The committing party's own clock. Unix time in milliseconds. |
| `time_precision_ms` | `null` or a stated precision from 0 to 3600000. The true commit time lies within plus or minus this value. `null` means the committing party states no precision. The member is still required. |
| `log_id` | `null` or the transparency log the signed record is submitted to. |

The set of members is closed. A missing or unknown member is an error.

### 2.1 Who signs

The committing party signs. Its key is trusted out of band through `trusted_committer_keys`. The verifier also receives the agent keys of the chain. These are the `delegatee_signing_key` values of each hop. A record signed by one of them is the agent's own statement about its own effect. It is refused. A match on either `kid` or key bytes refuses it.

### 2.2 Log inclusion

A party cannot sign the log position of a record it has not yet submitted. So the signed record names only the log in `log_id`. The inclusion proof travels beside the envelope as a `LogInclusion` with `log_id` and `leaf_index` and `tree_size` and `proof`. The leaf is SHA-256 over `0x00` and the JCS bytes of the complete signed envelope. This is the existing `transparency.leaf_hash` convention. The same holds for a revocation record in a log.

The caller verifies the log head first. It uses `tlog.verify_checkpoint` or `transparency.verify_witness_checkpoint` for the log signature and the witness quorum. The commit verifier then checks each inclusion proof against that verified head. In this alpha the proof must be against a head of the same tree size. Consistency proofs across sizes are left to the caller.

## 3. Ordering a commit against a hop revocation

`order_commit_against_revocation` takes a verified commit and one verified revocation of a hop in its chain. It returns one of three orders.

- `commit_before_revocation`
- `commit_after_revocation`
- `unresolved`

The rules apply in this order.

1. **Log order.** This rule applies when the commit record and the revocation record are both proven included in the same verified log. It works in one direction only. A commit record can only be signed and logged after its commit. So a commit index lower than the revocation index shows that the commit came before the revocation entry. The result is `commit_before_revocation` with basis `log:<log id>`. No clock is consulted. A commit index higher than the revocation index places nothing. The record may have been signed and logged long after the commit. The verifier then goes on to rule 2 and then to rule 3. A shared index is an error.
2. **Time.** Otherwise the commit window is `committed_at_ms` plus or minus `time_precision_ms`. The revocation window is `effective_at` in milliseconds plus or minus the revocation precision. The revocation precision comes from the verifier's own trust configuration for the revocation source. It never comes from a record or a packet. The windows decide only when they do not overlap. Windows that touch do not decide. A commit record with `time_precision_ms` of `null` has no window. Time then decides nothing.
3. **Unresolved.** Otherwise the order is `unresolved` and `need` is `ordering`. ADAE does not guess.

The result carries `basis` with `log:<log id>` or `time` or `null`. It carries `need` with `ordering` when the order is `unresolved` and `null` otherwise. It also carries both windows and any log indices. The commit window is `null` when the record states no precision.

### 3.1 Failing closed

Any of the following raises `CommitRecordError`. None of them falls back to a weaker basis.

- a malformed record or a bad signature
- an untrusted committer key or a key of the agent
- a chain or invocation or committer or action or resource that does not match
- a revocation of a hop that is not in `chain_digests`
- an inclusion proof that does not verify
- an inclusion for a log the signed record does not name
- an inclusion with no verified head or against another tree size
- a commit precision that is not `null` and not an integer from 0 to 3600000
- a revocation precision outside 0 to 3600000

A commit record with `null` precision is not bad evidence. It is valid and gives `unresolved` unless the log places the commit first.

A caller that needs a yes or no answer uses `commit_preceded_revocations`. It is true only when every revocation in scope orders the commit before it. `unresolved` is not authorized. An empty list is an error. A caller with no revocation in scope decides that case itself.

## 4. Relation to AMEP

The rules follow the AMEP specification where that made sense.

- AMEP Section 5.12.7 orders a revocation by its position in a log and lets an inclusion proof travel unsigned beside the signed record. This profile does the same.
- AMEP Section 5.12.2 takes clock skew from the key set and never from the packet. This profile takes the revocation precision from verifier configuration for the same reason. The commit precision is signed by the committing party.
- AMEP Section 5.12.2 says that an order resting only on a default bound decides nothing. This profile has no default precision. A window is stated or it is `null`. A `null` window decides nothing. This matches the AMEP result `unresolved` with need `ordering`.
- AMEP orders a commit record by a log in one direction only. Its vector `revocation-log--the-effect-s-own-receipt-is-logged-after-the-revocation` shows the case where the log places nothing. Rule 1 does the same.
- stafordtituss/amep#187 places responsibility on the server when the call came before the revocation and only the effect came after it. That is the case this record lets ADAE detect. This profile reports order only. It does not assign responsibility.

The SCITT folder in w3c-cg/agent-identity was not found on its main branch or in its open pull requests at the time of writing. The SAG-CTR registry is a SCITT transparency service. A SCITT receipt can be mapped to `LogInclusion` when the registered statement is the complete commit envelope. That mapping is not implemented here.

## 5. Vectors

The shared set is five vectors co-authored by Daniel Carredano (ADAE) and Staford Titus Selvaraj (AMEP). They are on branch `delegation-continuity-folder` of https://github.com/stafordtituss/agent-identity at `eeeeacf` (w3c-cg/agent-identity#8). They live under `test-materials/delegation-continuity/`. The generator is `tools/commit_record_pair.py` in that folder. The expected results were pinned before any run.

| Vector | Receipt | Revocation | Commit | Commit precision | Expected |
|---|---|---|---|---|---|
| `must-reject/revoked-before-commit.json` | t=10 | t=15 | t=20 | 1 s | `violated` (I6) |
| `positive/revoked-after-commit.json` | t=10 | t=25 | t=20 | 1 s | `preserved` |
| `must-reject/revoked-before-commit-no-ordering-record.json` | t=10 | t=15 | t=20 | none | `unresolved` (I6) need `ordering` |
| `must-reject/revoked-after-commit-no-ordering-record.json` | t=10 | t=25 | t=20 | none | `unresolved` (I6) need `ordering` |
| `positive/revoked-after-commit-log-order.json` | t=10 | t=25 | t=20 | none | `preserved` by log order |

These are AMEP packets. ADAE reads them through an adapter that maps the AMEP commit record to `adae-commit/1`. The key's `clock_skew` becomes `time_precision_ms`. No `clock_skew` becomes `null`. A log inclusion becomes a `LogInclusion`. The adapter is not part of this repository. Its mapping rules are a translation choice and not part of this profile.

The two earlier ADAE drafts in `conformance/commit-record-v1/vectors.json` are superseded by this set. They are kept as regression fixtures for the reference code. Regenerate and run them with:

~~~bash
python tools/commit_record/generate.py --check
python tools/commit_record/run.py
python tools/check_commit_record_schema.py
~~~

## 6. Limits and open questions

- The verifier does not check that the commit time lies inside the delegation validity interval. Receipt-time checks still do that.
- The record does not carry an independent time stamp or beacon. AMEP Section 5.12.8 has these.
- The verifier does not weigh whether the committing party gains from a given order. AMEP calls this supplier interest.
- Propagation windows for revocations are not modelled.
- Only `committed` is defined as an outcome. Records for accepted but not yet committed work are not defined.
