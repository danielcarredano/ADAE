# Item 5 (H5) — independent provenance

Status: implemented in 0.18.0 (`signing.py`, `receipts.py`, `tlog.py`,
`witness.py`, `provenance_verify.py`, migration `20261202000500`, v4 RPC).

## What changed

1. **Signed receipts.** Every accepted action gets an `adae-receipt+jws`
   (EdDSA over JCS, exact header `{alg, kid, typ}`) signed through the signer
   interface (`LocalEd25519Signer` or `KmsEd25519Signer`). The receipt binds
   tenant, action JTI and digest, previous action digest, every delegation
   digest, delegatee, consumer, verification digest, request-binding digest,
   revocation epoch and the log origin. `PostgresLedger(receipt_signer=…)` is
   required; acceptance fails closed without it.
2. **Logged in the same transaction.** `ada_accept_action_v4` requires the
   receipt, checks `sha256(receipt_jws)`, checks that the leaf text binds
   tenant/action/receipt, and appends it with `ada_append_log_leaf_v1`, which
   **recomputes** the RFC 6962 leaf hash from the exact stored bytes. No
   accepted action can exist without its signed receipt and log leaf.
3. **C2SP checkpoints.** `tlog.py` implements `tlog-checkpoint` bodies,
   `signed-note` Ed25519 signatures and verifier keys, and `tlog-cosignature`
   (`cosignature/v1`, timestamped). The log operator signs with its own key.
4. **Independent witnesses.** `adae-witness` is a standalone process with its
   own key and state (`keygen`, `vkey`, `serve`). It implements the
   `tlog-witness` `add-checkpoint` exchange: verifies the log signature,
   verifies consistency from the last tree it cosigned, persists the new size
   and root (fsync + atomic rename) **before** cosigning, answers 409 with its
   size on `old` mismatch, 422 on an inconsistent (split-view) tree, 403 on a
   bad log signature, 404 on an unknown origin. A witness refuses a key equal
   to the log key.
5. **Quorum.** `verify_checkpoint` requires the log signature plus cosignatures
   from at least `quorum` distinct configured witness keys; the log key can
   never be configured as a witness, a key under two names counts once, and a
   checkpoint signed only by the operator fails. `PostgresLedger.publish_checkpoint`
   gathers cosignatures over HTTP, verifies the quorum and only then stores the
   note in append-only `ada_log_checkpoints` (monotonic, never ahead of the
   log).
6. **Signed evidence.** `get_provenance_evidence` exports the receipt, leaf,
   inclusion proof against the newest witnessed checkpoint, the execution event
   chain, and an `adae-evidence+jws` signature over the bundle digest.
7. **Offline verification.** `adae-verify EVIDENCE --receipt-key jwk.json
   --log-key VKEY --witness-key VKEY… --quorum N [--trusted-checkpoint note
   --consistency-proof proof.json]` verifies bundle signature, receipt, leaf
   binding, inclusion, checkpoint + witness quorum, append-only consistency
   with a previously trusted checkpoint, and the execution chain, with no
   network access and no operator trust.
8. L10: `KmsEd25519Signer.public_jwk()` now returns exactly `{kty,crv,kid,x}`
   and an opaque `kid` (no AWS account ID).

## Tests

`tests/test_provenance.py`: hash-proof equivalence with the reference Merkle
library; note/vkey round trips; quorum rules (below quorum, operator
self-cosigning, aliased keys, unsigned/tampered/wrong-origin notes); witness
split-view rejection, 409/403/404 handling and restart persistence; receipt
`alg: none`/HS256/kid confusion/`jku`/tamper; an end-to-end run with **three
separate `adae-witness` processes**, PostgreSQL acceptance, checkpoint
publication, execution, evidence export, library and CLI verification, and
negative cases (forged receipt, wrong leaf index, reordered proof, tampered
execution event, log-only signature, foreign receipt key, missing consistency
proof, log key smuggled in as a witness). `tests/test_verify_evidence_cli.py`
covers the existing `adae-verify-evidence` CLI (previously 0%).

## Limits / follow-ups

* Witnesses are run by whoever deploys them; real independence requires
  operators outside the log operator's control (e.g. an Armored Witness /
  Sigstore-style network). The protocol is compatible; enrolment is
  operational.
* Execution completion events are hash-chained and included in evidence but are
  not separate log leaves yet.
* Checkpoint publication is a pull job (`publish_checkpoint`), not a daemon.
