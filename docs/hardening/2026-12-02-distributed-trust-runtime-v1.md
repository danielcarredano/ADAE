# ADAE Distributed Trust Runtime v1 — Operations and Security Runbook

## Architecture boundary

The coordinator is a per-tenant SQLite-backed Cloudflare Durable Object. It is a strongly consistent edge projection and admission service, not a second canonical ledger.

Supabase/PostgreSQL remains authoritative for append-only tenant revocation epochs and event history; signed source revocation provenance; consumer registration and active public signing keys; delivery outbox, leases, exact-epoch acknowledgements and receipt verification; and the transaction that linearizes an accepted action against revocation and durable one-time execution claims.

The Cloudflare Durable Object stores a derived, replayable copy of the revocation head, a subject-revocation index, and bounded replay admission claims. It never receives a Supabase service-role credential and never authorizes an external side effect on its own. The Python execution gateway verifies the durable database receipt first, checks the distributed claim second, revalidates workload identity third, and only then enters the adapter.

## Trust domains and request flow

1. RevocationPropagationWorker verifies the source signed_event JWS against its configured root and binds its claims to the exact Postgres event row.
2. CloudflareTrustCoordinator.deliver_revocation signs the exact request method, path, and body digest with service-to-service HMAC.
3. The Cloudflare Worker authenticates the request, routes to a deterministic tenant Durable Object, and the object accepts only the next epoch with the expected previous digest. Identical retries are idempotent; forks, gaps and rollback are rejected.
4. The Durable Object signs the existing adae-revocation-ack/1 acknowledgement profile. Python verifies the signature and event, epoch, tenant and consumer binding. The existing Supabase outbox worker then persists the acknowledgement in PostgreSQL.
5. Before execution, ADAE's Postgres transaction creates its authoritative action attempt. The optional Cloudflare replay guard then atomically claims the action JTI while checking every delegation digest in the receipt chain against the durable revocation projection. A conflict or unavailable coordinator is terminally failed before adapter invocation.

The network-level request identity (service HMAC plus optional Cloudflare Access Service Auth) is not the same as the application principal. The signed replay claim separately binds the application principal, OAuth client, executor SPIFFE ID, database attempt ID, action digest, and entire delegation chain.

## Prerequisites

- Cloudflare Workers account access and permission to deploy Workers and SQLite-backed Durable Objects.
- A dedicated ADAE hostname under a customer-controlled domain.
- A Cloudflare Access Service Auth application for that hostname, with a Service Token for the ADAE host runtime.
- A registered ADAE revocation consumer in the target Supabase tenant, using the public Ed25519 key that matches the Worker's private signing key.
- A 32-byte HMAC key shared between the ADAE host and Cloudflare Worker, delivered independently through each platform's secret manager.
- A production ADAE host with TLS, SPIFFE workload identity and customer-approved adapters.

No production resource was created during this milestone. The Cloudflare account inspected during development had no Durable Object namespaces. No production secrets, custom hostname or Access application were available in the connected workspace.

## Configure local tests

~~~bash
cd cloudflare/adae-trust-coordinator
npm install --legacy-peer-deps
npm test
npx wrangler deploy --dry-run
~~~

The HMAC material in conformance/cloudflare_trust_v1.json is intentionally public test-only data. It must never be reused in production.

## Generate signing keys

Generate each production key once in a controlled operator environment. The script writes the private file as mode 0600 and does not print private material.

~~~bash
umask 077
python scripts/generate_cloudflare_trust_key.py   --private-pkcs8-b64-out /secure/adae-cf-signing-key.pkcs8.b64   --public-jwk-out /secure/adae-cf-signing-public.jwk.json
~~~

The key ID printed by the command is used as ADAE_COORDINATOR_KEY_ID. Provision the private PKCS#8 Base64 file as the Worker secret ADAE_COORDINATOR_SIGNING_KEY_PKCS8_B64. Register only the public JWK in Supabase.

Generate an independent random 32-byte HMAC key with a cryptographically secure secret manager. Store its Base64 form in the Worker's ADAE_COORDINATOR_HMAC_KEY_B64 secret, and store the raw decoded bytes in the ADAE host secret manager as ADAE_CF_HMAC_KEY_B64. Do not put either value in source control or Wrangler plaintext variables.

## Worker configuration and deployment

The Worker name is adae-trust-coordinator. Its Wrangler configuration intentionally sets workers_dev=false and preview_urls=false. It has no public workers.dev endpoint. Deployment must be paired with a dedicated, customer-approved hostname and Cloudflare Access policy.

Set non-secret identifiers:
- ADAE_COORDINATOR_CONSUMER_ID
- ADAE_COORDINATOR_KEY_ID

Set secrets using Cloudflare's secret manager. Do not place secret values in wrangler.jsonc.

~~~bash
cd cloudflare/adae-trust-coordinator
wrangler secret put ADAE_COORDINATOR_SIGNING_KEY_PKCS8_B64 < /secure/adae-cf-signing-key.pkcs8.b64
wrangler secret put ADAE_COORDINATOR_HMAC_KEY_B64
wrangler secret put ADAE_COORDINATOR_CONSUMER_ID
wrangler secret put ADAE_COORDINATOR_KEY_ID
~~~

The HMAC secret and signing key must be available before any protected route becomes reachable. Attach the custom hostname only after a Cloudflare Access Service Auth application requires the ADAE Service Token. Do not create an unprotected public route. Keep operational routes under /internal/v1/; /health/live exposes only a constant liveness response.

## Register the public key in Supabase

Only a tenant administrator may approve the consumer. Record their approval reference out of band, verify the public key fingerprint independently, and then run:

~~~bash
export ADAE_DATABASE_URL='postgresql://...?...sslmode=verify-full'
python scripts/register_cloudflare_revocation_consumer.py   --tenant-id '<tenant-uuid>'   --consumer-id '<configured-consumer-id>'   --display-name 'ADAE Cloudflare Trust Coordinator'   --key-id '<generated-key-id>'   --public-jwk /secure/adae-cf-signing-public.jwk.json   --approval-reference '<change-ticket-or-approval-id>'   --confirm-tenant-admin-approval
~~~

This calls the existing PostgresLedger.register_revocation_consumer API. It does not apply migrations, create a tenant, or grant a client role. The script accepts public-only JWK data and requires database TLS.

## Host integration

Construct the coordinator in the trusted host process. Raw HMAC bytes must equal the bytes represented by the Worker's standard-Base64 HMAC secret. Configure the Cloudflare Access Service Token separately from HMAC.

~~~python
import base64
import json
import os

from ada_ledger.cloudflare_trust import CloudflareTrustCoordinator
from ada_ledger.host_runtime import create_production_runtime

coordinator = CloudflareTrustCoordinator(
    base_url=os.environ["ADAE_CF_COORDINATOR_URL"],
    consumer_id=os.environ["ADAE_CF_CONSUMER_ID"],
    key_id=os.environ["ADAE_CF_COORDINATOR_KEY_ID"],
    hmac_key=base64.b64decode(os.environ["ADAE_CF_HMAC_KEY_B64"], validate=True),
    trusted_public_jwk=json.load(open(os.environ["ADAE_CF_PUBLIC_JWK_FILE"], encoding="utf-8")),
    access_client_id=os.environ["CF_ACCESS_CLIENT_ID"],
    access_client_secret=os.environ["CF_ACCESS_CLIENT_SECRET"],
)

runtime = await create_production_runtime(
    config=production_host_config,
    adapters=customer_approved_adapters,
    replay_guard=coordinator,
)
~~~

If the coordinator is explicitly configured, the execution gateway fails closed on coordinator errors and records a terminal failure before adapter invocation. If no replay guard is supplied, the prior Postgres-only behavior is retained. Do not claim the distributed layer is active unless the production host is started with the coordinator and Cloudflare Access credentials.

## Freshness and verification

A signed status snapshot is valid for no more than five seconds. The verifier must compare tenant ID, consumer ID, epoch, and latest event digest to a fresh canonical head read from PostgreSQL. A signature does not establish freshness by itself. A stale, future-dated, mismatched or unknown-key status proof is rejected.

The Durable Object consumer ACK uses the existing registered consumer key model. The ACK is accepted by PostgreSQL only after the existing worker verifies the signature and exact epoch/event binding. Do not mark a delivery complete based on a Worker HTTP 200 alone.

## Rebuild and disaster recovery

PostgreSQL event and epoch tables are the source of truth. If a Durable Object is lost or a namespace is replaced:
1. Disable protected execution for the affected tenant while rebuilding.
2. Read the canonical event history/outbox from PostgreSQL in ascending epoch order.
3. Verify each source event JWS and its tenant, reason, subject digest, epoch and predecessor link.
4. Redeliver events in order to the new Durable Object using the same authenticated consumer identity.
5. Compare the signed Worker status against the exact canonical PostgreSQL head.
6. Confirm the existing Supabase consumer acknowledgement/outbox state and perform an isolated replay-denial test.
7. Re-enable the tenant only after all checks pass.

The Worker does not offer an arbitrary set-epoch or snapshot import endpoint. Rebuild occurs by replaying the canonical append-only event stream, not by trusting a caller-provided head.

Replay claims are retained for a bounded operator-configured interval (default one day, maximum seven days). PostgreSQL's permanent action receipt/attempt record remains the ultimate replay barrier even after the Cloudflare claim retention expires. Indeterminate external effects must never be released or retried solely because an edge replay record expired.

## Key rotation and compromise

- Provision a new signing key with a new key ID.
- Register the new public key in the tenant's existing consumer-key registry and activate it according to the tenant's approved key lifecycle process.
- Deploy the matching private key to the Worker and verify a signed ACK and status proof with the new key.
- Keep prior public keys active only for the explicitly approved overlap window required to verify in-flight receipts and acknowledgements.
- Revoke or expire the old key through the existing Postgres consumer-key lifecycle process after the overlap period; do not delete evidence signed by it.
- Rotate HMAC and Cloudflare Access Service Tokens separately. HMAC rotation can be staged with an overlap verifier only after an explicit dual-key protocol version is implemented; the current Worker accepts one HMAC key at a time, so coordinate a maintenance window and fail closed while host and Worker secrets change.

The generator never prints private key material and refuses to overwrite existing output files. Keep the private file mode 0600 or move it immediately to a managed secret store.

## Security and availability limits

- Durable Objects serialize operations for one tenant object, not as a global cross-tenant transaction. They do not replace PostgreSQL's cross-service action/revocation linearization.
- Cloudflare state is a derived consumer projection. PostgreSQL remains the canonical recovery source.
- HMAC request authentication plus Access Service Auth is transport/service authentication. It does not prove an application principal's identity; signed receipts and workload identity do that.
- The source event signature is verified by ADAE's existing revocation propagation worker before calling the Cloudflare consumer. Do not call the Worker endpoint from another client that bypasses that verifier.
- A coordinator outage blocks configured protected execution; it must not silently fall back to the Worker cache or a local in-memory replay store.
- Cryptographic action attribution and signed responsibility records are evidence of identified actors and approved responsibility bindings. They do not by themselves adjudicate legal liability.
- External security review, failure-injection tests against a deployed private Worker, multi-region operational validation, backup/export and service-level commitments remain required before production certification.
