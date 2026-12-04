<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:0ed5a812ff83ab8447b48ab7c37504f344cbe986b033299f956e3418fa637a62 -->

# Implementing the ADAE acceptance ledger

PostgreSQL 17.12 is the tested reference. The externally observable transition rules below describe the hardened v4 path. The [0.21 profile](protocol-profile-adae-021-v1.md) defines signed wire objects, identity checks and error semantics. SQL function names, table layout, lock algorithms and isolation-level names are implementation details. An implementation must preserve the outcomes, including under concurrency and restart.

| Transition | Preconditions and durable effect |
|---|---|
| Accept | Authenticate the tenant, peer, terminal proof and request. Verify every signed envelope, parent link, attenuation, terms and scope against authoritative trust. In one tenant-serialized transition, validate the current time window, exact epoch and acknowledgements, revocation dependencies, nonce, chain head and every ancestor's call/spend budget. Consume the nonce once, charge every hop, store the accepted action, signed receipt, binding and log leaf together. Return acceptance only after durable commit. |
| Revoke / acknowledge | An authorized event advances the tenant's ordered hash-linked head once. The consumer records authenticated application of each event in order. Acknowledgement establishes freshness; it never restores revoked authority. Acceptance and claim must agree on their order relative to effective revocations. |
| Claim | Only a matching, accepted and unused receipt may transition to claimed. Recheck current binding, revocations and expiry at the execution boundary. Atomically acquire one execution attempt and idempotency key before dispatch. A denial causes no dispatch. Revoking after a side effect starts cannot retract it. |
| Complete | Record succeeded, failed or indeterminate against the existing claim. Preserve evidence of the attempt. An uncertain external effect requires reconciliation by the same durable identifier; it does not authorize a new execution. |
| Reject / unavailable | A rejected acceptance leaves nonce, spend, accepted action, binding, receipt and leaf unchanged. Missing authoritative state cannot authorize either acceptance or claim. A lost response can hide a committed transaction: reconcile before retrying. Do not infer rollback from a timeout. |

**Alternative backends.** One possible implementation uses a durable per-tenant transaction with conditional writes; another uses a replicated, ordered command log. All ancestor budgets shared across requests, nonce uniqueness, receipts, audit data and revocations must participate in the same ordering. A cache or eventually consistent replica alone cannot decide acceptance during a partition. Cryptographic verification is distinct from storage integrity: retaining counters without verifying signed inputs would implement only part of this profile.

**Time.** Use trusted verifier time for signatures and fresh authoritative ledger time after waiting for serialization. An envelope is valid on `[not_before, expires_at)` with no extra grace. With the reference defaults, an epoch observation is admissible from ledger second minus five through ledger second plus two, inclusive, and its epoch must exactly match the durable head. Changing the permitted age is a policy decision. Do not apply that window to token expiry, SVID validity or other profiles. A short delay is acceptable while all predicates hold. Outside the window, reject and acquire a new observation before a new attempt. This protocol assumes trustworthy time at the enforcement points; it cannot detect a common offset shared by all authorities. Operators requiring bounded UTC error need an independent time-health signal and must suspend admission when that bound cannot be established.

**Transport topology.** Each envelope represents a signature grant, not a network leg. In direct mTLS, only the client and the enforcing listener terminate the connection. An L4 pass-through adds no TLS identity. An L7 proxy terminating and opening a new connection is the authenticated immediate peer on the second leg. The original caller's certificate or thumbprint cannot be reconstructed from an untrusted forwarded header. Use the [explicit relay binding policy](cross-layer-binding-v1.md) and satisfy the applicable token and proof bindings for the actual peer; otherwise deny.

## Reproduce the evidence

On Linux use Python 3.11 with `python -m pip install -c proof/constraints.txt -e '.[test]'`, the Go version in [go.mod](../interop/go/go.mod) or later, and a **disposable** PostgreSQL admin URL (the harness creates, migrates, briefly disables connections to, and drops its own database). The [proof pack](../proof/run.sh) pins the PostgreSQL 17.12 image digest. From the repo root:

```sh
ADA_TEST_BASE_DATABASE_URL='postgresql://postgres@localhost/postgres' make edge-proof > edge-results.json
```

Set the URL to your local test cluster. A failed assertion or missing prerequisite exits nonzero. Compare decisions and state changes across machines; latency is descriptive. The [recorded result](verification/edge/postgres-17.12.json) includes the runtime revision, benchmark source hashes, versions, p50/p95/p99 timings and fault outcomes.

| Signed envelopes | Raw signature bytes | Chain bytes (JCS) | Ed25519 only, p50 ms | Whole chain verify, p50 ms | Signed PG acceptance, p50 / p95 ms |
|---:|---:|---:|---:|---:|---:|
| 1 | 64 | 611 | 0.129 | 0.335 | 5.079 / 6.321 |
| 5 | 320 | 3,307 | 0.586 | 1.418 | 8.205 / 10.202 |
| 10 | 640 | 6,687 | 1.150 | 2.763 | 11.889 / 14.946 |

Each measurement uses 100 sequential samples per depth after a warmup, rotating the order. The timings are separate measurements; do not add them together. One additional hop adds one 64-byte Ed25519 signature (86 base64url characters), plus payload and linkage. The crypto-only measurement starts with decoded keys and bytes. Acceptance includes chain re-verification, a signed receipt and a local commit as the restricted service role; acquiring the epoch, issuing the chain, network mTLS and downstream execution are outside the timer. There were no intermediate proxies in this benchmark.

**What passed.** Go and Python agreed on the ordered IDs of all three signed chains. The [six-step portable trace](../proof/edge/state-trace.json) matched PostgreSQL and a separate file-backed SQLite model: accept, deny replay, deny excess spend without consuming the nonce, accept its affordable retry, revoke the parent, and deny its descendant. The test checks durable counts and per-hop spend after each step. SQLite models the sequential transitions *after verification* for one tenant; it is not a second complete ADAE service.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a8d7552da00ef5ed1478a16b16ee26a39dc53b258fa2b1f717def78e01f1450e -->

The reference ledger denied requests when issuer and verifier clocks agreed with each other but were an hour ahead of or behind the ledger. The verifier also rejected the reverse case, with only its clock offset. Epoch observations displaced by ±8 s were rejected. A 100 ms lock hold allowed acceptance; a 6.1 s hold made the observation stale. Killing a blocked database session before commit left no partial acceptance. With all lab runtime sessions closed and reconnects refused, even a cached epoch and a previously accepted receipt produced no new acceptance, spend or execution attempt. The receipt could be claimed after recovery. These tests inject timestamps and database unavailability; live NTP corrections, a drifting database clock, multi-region consensus and post-commit response loss were not exercised here.

### Losing the response after commit

Run `bash proof/failover/run.sh` from the checkout on Linux with a local Docker daemon and the Python test dependencies above (set `PYTHON` to your virtual environment's interpreter). This separate test creates a primary and a physical streaming standby using the pinned PostgreSQL 17.12 image. It requires synchronous replay (`remote_apply`). After the ledger commits a seven-unit action, the test server kills the primary before writing any receipt bytes to its loopback client. It promotes the standby only after the old primary has stopped.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:799afcfe35a23c35518ed11b19968f1a693d6d969035454e517defddb51bb967 -->

The [original recorded run](verification/edge/postgres-17.12-failover.json) recovered the original signature and action digest by tenant and action ID. Retrying the same nonce and action ID was rejected. The promoted ledger contained one accepted action, one nonce and one seven-unit charge against each of the three hop budgets. Two competing execution claims yielded one successful simulated adapter call and one replay denial. GitHub Actions now runs the depth proof and both recovery modes and uploads a JSON scorecard for each.

Use `bash proof/failover/run.sh during-commit` to interrupt the database connection before the driver receives a COMMIT result. The test pauses replay, observes PostgreSQL waiting in synchronous COMMIT and confirms the standby has flushed the WAL before stopping the primary. The driver must report a connection error. The recovery process promotes the standby after resuming replay, verifies the persisted signed receipt and confirms the charge retry is rejected.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:ca072f4aec961b19951e99d880a673dd305477bdb51fc264f33583be2eca025a -->

In both modes a separate executor process exits after committing a payment to a durable SQLite provider fixture, leaving the ADAE attempt in the claimed state. A restart cannot obtain a new execution claim. The test reconciler reads the stored idempotency key, looks up the original payment, verifies that a manual same-key provider retry returns that payment without creating another, and records completion. This exercises the existing operator reconciliation contract with a simulated idempotent provider. It does not implement automatic production reconciliation or test asynchronous replication or a live payment provider.

### Recovery from two writable timelines

Run `bash proof/failover/run.sh split-brain` on the disposable pair. After one signed acceptance commits with synchronous replay, the lab stops submitting application requests. It promotes the standby while the original primary is still running and proves divergence by committing a different diagnostic row on each writer. Only the old node's diagnostic transaction uses local commit. The lab designates the promoted node as the survivor, stops the old writer, discards its lab volume and rebuilds that node as a read-only replica from a fresh base backup. Before declaring recovery, it checks that the survivor's marker remains, the abandoned marker is absent, the original signed receipt is recoverable, retries do not produce a second charge or claim, and the rebuilt node replays the completed execution.

This is an operator-directed recovery exercise with a known common ledger history and no business writes during divergence. It does not select the authoritative history automatically or merge conflicting writes. In a deployment, suspend admission and dispatch, fence competing writers, preserve both histories and reconcile any divergent actions and external effects before discarding data or resuming traffic. Unfenced independent writers cannot guarantee a single spend decision.

### Portable execution trace

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:3424d0f84a5890391b93198cf0a6767c94e03349910f960d6792c85b1d6ae127 -->

`make edge-proof` also runs an [11-step trace](../proof/edge/execution-trace.json) through the PostgreSQL reference and a separate SQLite model. Each step specifies the observable decision, number of accepted actions, spend at every hop and durable execution attempts. It covers a duplicate claim while claimed, an indeterminate completion, a denied retry after that completion, and denial of a previously accepted receipt after ancestor revocation. This tests sequential state transitions for one tenant. Independent implementation by an outside team and provider-specific reconciliation are separate validation steps. The same command gives Go and Python identical signed chains at 1, 5 and 10 hops and checks both implementations at four exact times: one second before validity, the first valid second, the last valid second and the first expired second.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->