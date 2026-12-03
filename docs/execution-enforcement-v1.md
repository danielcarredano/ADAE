# ADAE Execution Enforcement Gateway v1

ADAE 0.16.0 adds a second, mandatory authorization check at the protected tool's execution boundary. An `adae_authorize_action` allow decision is a durable authorization receipt; it is **not** a reusable bearer capability and it does not itself execute an external effect.

## Execution flow

1. The OAuth-protected MCP resource server verifies the agent token and the authorization backend verifies the signed delegation chain, tenant policy, budget, workload SVID, and fresh revocation watermark.
2. PostgreSQL commits the accepted action and its immutable receipt context in the same transaction. The context retains the exact action record, canonical parameter object and digest, complete delegation digest list, verification evidence and evidence digest.
3. The executor receives only the receipt JTI and action digest. At `adae_execute_action`, ADAE obtains the authenticated tenant, subject, and OAuth client from the host token verifier; the agent cannot supply a replacement payload or select an arbitrary downstream adapter.
4. The executor's host-verified SPIFFE JWT-SVID is rechecked for the exact gateway audience and expiry. The database claim function shares the tenant advisory lock used by authorization and revocation, re-reads the accepted action and receipt context, binds the caller identity and downstream audience, validates active revocation-consumer registration, verifies the entire revocation-history watermark, and checks every ancestor delegation against both current and legacy revocation records.
5. A unique `(tenant_id, action_jti)` attempt is inserted before the adapter is invoked. The stable idempotency key is `adae:{tenant_id}:{action_jti}`. The claim row and `claimed` event commit together. A duplicate invocation gets a unique-constraint replay denial and cannot invoke an adapter.
6. The adapter result is recorded as one terminal transition (`succeeded`, `failed`, or `indeterminate`) with a new hash-linked event. Receipt context and event rows are append-only. Attempt identity is immutable and the only allowed update is `claimed` to one terminal state.

## Receipt verification

The gateway recalculates the action-record SHA-256/JCS digest, parameter digest, complete ancestor list, verification-record digest, result/evidence digest, executor workload binding, tenant/subject/client binding, action/resource and configured audience. Receipt parameters are copied from the durable database record, not from the execution call. Sensitive field names (passwords, tokens, secrets, API keys, private keys and similar credential material) are rejected at the MCP authorization tool edge.

## One-time and failure semantics

The database claim is durable and at-most-once at the ADAE boundary. A second MCP call using the same accepted JTI is rejected even after process restart or on another worker. The adapter receives the same stable idempotency key. Reference adapters are idempotent too.

No general-purpose system can promise exactly-once side effects across an arbitrary remote service and PostgreSQL without cooperation from that service. A crash after claim but before recording the result leaves the attempt in `claimed`; a transport failure after calling an adapter is recorded as `indeterminate`. ADAE does not automatically release or replay these claims. Operators must reconcile the remote system using the stable idempotency key before deciding on a controlled recovery. Never treat `claimed`, `indeterminate`, a missing receipt, a database error, stale revocation state, or an unknown status as permission to retry a non-idempotent operation.

The execution claim and revocation append serialize under the same tenant advisory lock. If the claim commits first, the operation has crossed the durable execution boundary before the revocation. If revocation commits first, the subsequent claim observes it and refuses to invoke the adapter.

## PostgreSQL migration and host wiring

Apply `migrations/202611300006_execution_enforcement_v1.sql` after migrations 001–005. It creates `ada_action_receipt_context`, `ada_action_execution_attempts`, and `ada_action_execution_events`, enables tenant-scoped read RLS, revokes direct table mutations, and grants the service role only the narrow claim/completion RPCs.

At runtime, supply:

- a `PostgresLedger` connected with a narrowly scoped service credential;
- the `VerifiedSpiffeJwtSvid` returned by the host's `verify_jwt_svid` verification against an explicitly trusted SPIFFE bundle and exact gateway audience;
- adapters with exact `action_name` and `audiences` allowlists;
- an OAuth `TokenVerifier` whose verified token contains tenant, subject, client identity, MCP resource and scopes, including `adae:execute` for execution.

Example wiring (the SPIFFE bundle and OAuth verifier are supplied by the deploying organization):

```python
from ada_ledger.execution import ExecutionGateway
from ada_ledger.mcp_server import create_adae_mcp_server
from ada_ledger.postgres import PostgresLedger

ledger = PostgresLedger(database_url)
await ledger.open()
executor_svid = verify_jwt_svid(
    jwt_svid, trust_domain="example.org", bundle=trusted_bundle,
    audience="adae://execution-gateway",
)
gateway = ExecutionGateway(
    ledger=ledger,
    executor_svid=executor_svid,
    executor_svid_audience="adae://execution-gateway",
    adapters=[payment_adapter, cloud_adapter],
)
server = create_adae_mcp_server(
    backend=authorization_backend,
    token_verifier=token_verifier,
    issuer_url=issuer_url,
    resource_server_url=mcp_resource_url,
    execution_gateway=gateway,
)
```

When no `execution_gateway` is supplied, the MCP server exposes only the existing authorization and revocation-read tools. With a gateway, it additionally exposes `adae_execute_action`, which requires `adae:execute` scope.

## Included reference executors

- `PaymentReferenceExecutor` models a payment creation in local memory and returns a synthetic payment ID. It never calls Stripe, a bank, a card network, or any payment processor.
- `CloudOperationReferenceExecutor` applies create/update/delete operations only to local `sim://` resources. It never calls AWS, Azure, GCP, or another cloud API.

A production customer must implement and independently test its own adapters, downstream idempotency, result reconciliation and operational approvals. The reference adapters are demonstrations, not production payment/cloud integrations.

## Dashboard and independent evidence

Start the end-to-end local demonstration with:

```bash
python -m ada_ledger.demo --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765`. The dashboard offers payment simulation, cloud simulation, administrator revocation, and an attempt to run a second pre-authorized action after revocation. It displays the action receipts, one-time attempt status, adapter invocation counts, revocation epoch and evidence hashes. The final action must show `blocked_by_revocation`, with `downstream_invoked: false` and no execution attempt row.

Export the bundle using the dashboard's **Export evidence JSON** link or `GET /api/evidence`. Verify it with the standalone command:

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:12a51f3c6023c178c79afcb7b35973a0903562f5a018ac2ef40aaa1e9bd2660c -->

```bash
adae-verify-evidence --consistency-only adae-demo-evidence.json
```

<!-- /coderabbit-ai-generated:v1 -->

The verifier uses only the exported file and the local JCS/SHA-256 implementation. It does not call ADAE, use database credentials, or make a network request. It checks the canonical receipt/action digest, parameter and verification digests, each event's exact canonical JSON, event sequence and previous-digest links, revocation events, and the demo bundle digest. Any changed byte in the canonical evidence material invalidates the affected hash.

The runnable demo intentionally uses an in-memory fixture ledger and a fixture identity. The dashboard marks this clearly. It is not a production customer tenant, live PostgreSQL deployment, cryptographically authenticated external SPIFFE identity, real payment, or cloud operation.
