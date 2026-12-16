# ADAE durable revocation epoch-chain profile (`adae.revocation-epoch-chain.v1`)

Status: experimental, open conformance profile. This profile verifies the integrity of an exported durable epoch/event history. It does not itself deliver revocation events or prove that a consumer has applied them.

## Snapshot contract

A verifier receives three input values from one consistent database snapshot:

- `tenant_id`: the tenant whose history is being checked;
- `epochs`: ordered `ada_revocation_epochs` rows, each with exactly `tenant_id`, `epoch`, `event_digest`, and `previous_epoch_digest`;
- `events`: ordered `ada_revocation_events` rows, each with exactly `tenant_id`, `epoch`, and `event_digest`.

The host must obtain these rows from one trusted, transactionally consistent read. The Go verifier rejects unknown fields, duplicate JSON members, null arrays, cross-tenant rows, and snapshots larger than 64 MiB / one million rows.

## Verification rules

1. Both arrays have equal length. An empty pair represents epoch zero and has no head digest.
2. Rows are ordered and contiguous from epoch 1 through N. Boolean, non-integer, duplicate, missing, gap and out-of-order epochs are rejected.
3. Every row belongs to the requested tenant.
4. Every `event_digest` is unique lowercase 64-character SHA-256 hex.
5. Epoch 1 has a null `previous_epoch_digest`.
6. For each epoch N greater than 1, `previous_epoch_digest` equals the `event_digest` of epoch N-1.
7. The event row for each epoch has the same tenant, epoch and event digest as the epoch row. Missing, extra or mismatched event rows are rejected.

The verifier emits the tenant, current epoch, head event digest, event count and a reproducible chain digest:

`SHA-256(JCS([{epoch, event_digest, previous_epoch_digest}, ...]))`

The chain digest is a compact commitment to the ordered epoch rows; it is not a signature or proof that the source database was honest.

## Database export

`PostgresLedger.get_revocation_epoch_chain(tenant_id=...)` returns a `RevocationEpochChainSnapshot` using one SQL statement and therefore one MVCC snapshot. `snapshot.as_json()` produces the exact three-field JSON input accepted by the Go CLI. `snapshot.checked_at` is separate metadata and is not part of the signed/hashed chain projection.

## Independent implementations and tests

The Python reference and separately written Go verifier run the same 16 cases from `interop/go/testdata/revocation_epoch_chain_v1.json`. Accepted cases also compare the full Go result—including chain digest and head digest—against the Python reference output.

```bash
adae-conformance --profile revocation-epoch-chain --verbose
cd interop/go
go test -run '^TestPublishedRevocationEpochChainConformance$' -count=1 -v ./...
go run ./cmd/adae-verify --profile revocation-epoch-chain -input epoch-chain-snapshot.json
```

## Security boundary

A valid result proves only that the supplied snapshot is internally consistent under these rules. It does not authenticate the database source, prove a linearizable read against a concurrent append, bind a consumer's acknowledged epoch to this snapshot, prove event delivery or application, consume an acknowledgement JTI, or make a downstream side effect safe. Those controls remain separate acceptance requirements.
