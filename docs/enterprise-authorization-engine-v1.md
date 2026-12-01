# ADAE enterprise authorization engine v1

This release adds `PostgresMcpAuthorizationBackend`, the concrete backend for the OAuth-protected MCP server. It reads tenant principal policy and root-authority trust anchors from PostgreSQL, verifies signed Ed25519 delegation chains, checks revocation state for every chain node, and atomically records an authorized action through the existing PostgreSQL v3 action function.

## Authorization inputs and trust boundaries

The engine uses three distinct identities:

1. **MCP caller / agent principal:** the `subject` from the OAuth token after the host `TokenVerifier` has validated it. The terminal delegation's `delegatee` must exactly equal this subject.
2. **Tenant:** the verified `tenant_id` token claim. The caller cannot provide or override this value in MCP tool arguments.
3. **ADAE executor workload:** a separately verified `VerifiedSpiffeJwtSvid` supplied by the host. Its SPIFFE ID is the revocation-consumer identity passed into the atomic action function. It must have exactly the configured execution audience and be unexpired at action time.

The engine does not accept trust keys, policy, executor identity, revocation-consumer identity, or database credentials from an MCP tool caller.

## Tenant database records

The engine reads existing schema objects; this release does not add a production database migration.

### Principal policy

An `ada_principal_policies` row is required for `(tenant_id, principal_id=authenticated subject)`. This implementation consumes these fields:

- `authority_subjects`: array of root issuer identifiers the principal may rely on.
- `capability_ceiling`: array of exact action identifiers the principal may request.
- `approver_subjects`: validated and retained in policy context for future dual-control policy; this version does not yet implement a separate approval workflow.
- `organization_id`: recorded in authorization evidence.

A missing row, malformed policy array, unapproved issuer, or action outside the capability ceiling denies authorization. Policy changes take effect on the next request; the configured `policy_version` is a host-managed release identifier, while the database row's `updated_at` is recorded in the evidence.

### Root-authority trust anchors

A root key must exist in `ada_trust_anchors` with `key_type='root_authority'`, the exact root `subject` from the first delegation, `status='active'`, valid time bounds, a public Ed25519 JWK, and a matching RFC 7638 thumbprint. Root trust is resolved independently for the tenant. The chain verifier checks every signature, parent digest, issuer/delegatee transition, audience, requested action/resource, validity interval, and non-escalation of action/resource/hop/call/spend ceilings.

The first delegation issuer must also appear in the authenticated principal's `authority_subjects` array. An otherwise valid signature from an unapproved authority is denied.

## Revocation requirements

The host must provision the ADAE executor SPIFFE ID as an active revocation consumer for every tenant it serves and operate the revocation delivery worker so its acknowledgement prefix remains current. The engine requires at least one active acknowledgement key and a fresh, complete revocation watermark (default maximum age: five seconds). Missing consumer registration, gaps, stale watermarks, corrupt epoch history, expired workload SVIDs, and unknown state all fail closed.

The engine checks every signed delegation envelope digest against both:

- the monotonic `ada_revocation_events` ledger, and
- the legacy `ada_revocations` table for `subject_type='delegation'`.

The final action commit holds the same tenant transaction advisory lock used by revocation append. While holding it, PostgreSQL rechecks the complete chain's revoked digests, reads the previous action-chain head, and invokes `ada_consume_action_bundle_v3` in the same transaction. The function then checks revocation history integrity, exact-epoch consumer acknowledgements, workload-SVID expiry, nonce expiry, duplicate receipts, and durable call/spend ceilings before commit. This prevents a concurrent append/acknowledgement from slipping between the revoked-chain check and action acceptance.

`PostgresLedger.consume_authorized_action` requires its revocation-digest list to match the complete delegation records exactly once; callers cannot intentionally omit an ancestor digest.

## Action amount and durable receipt

`adae_authorize_action` accepts an optional `amount_minor` and `currency`. Amounts are non-negative integer minor units, and any positive amount must use the exact three-letter currency in the signed delegation chain. The PostgreSQL ledger applies the signed call and spend ceilings to every delegation in the chain.

An allowed decision must include the committed action's `action_jti` and `action_digest`, in addition to the decision ID and evidence digest. The ledger maintains a previous-action digest chain per tenant, agent, and terminal delegation. Action acceptance is a durable authorization/reservation record; this package does not itself perform the external payment, cloud change, or other side effect. The downstream executor must enforce the receipt at its own side-effect boundary and must not infer that a business operation completed merely because ADAE accepted the authorization record.

## Host wiring

```python
from ada_ledger.enterprise_authorization import PostgresMcpAuthorizationBackend
from ada_ledger.mcp_server import create_adae_mcp_server
from ada_ledger.postgres import PostgresLedger
from ada_ledger.interop import verify_jwt_svid

ledger = PostgresLedger(DATABASE_URL)
await ledger.open()

# The SPIFFE bundle must already be authenticated and pinned to this trust domain.
executor_svid = verify_jwt_svid(
    executor_svid_token,
    trust_domain="example.org",
    bundle=authenticated_spiffe_bundle,
    audience="adae-mcp-executor",
)
backend = PostgresMcpAuthorizationBackend(
    ledger=ledger,
    executor_svid=executor_svid,
    executor_svid_audience="adae-mcp-executor",
    policy_version="enterprise-policy-2026-12-01",
)
server = create_adae_mcp_server(
    backend=backend,
    token_verifier=oidc_token_verifier,
    issuer_url="https://identity.example.com/",
    resource_server_url="https://adae.example.com/mcp",
)
```

The MCP token verifier must return a verified `AccessToken` whose subject identifies the agent (not merely an unrelated human session), whose tenant claim is mapped by the trusted IdP, and whose scopes/resource match the MCP resource server. The ADAE executor SVID is a separate backend workload credential.

Keep `DATABASE_URL`, IdP/JWKS configuration, authenticated SPIFFE bundles, and any signing keys in the host secret/configuration system. Open and close `PostgresLedger` in the server process lifespan. Do not share one executor SVID across unrelated trust domains or tenants without a deliberate identity and revocation-consumer design review.

## Current boundaries

- The database backend, trust/policy lookup, durable budget reservation, and atomic revoked-chain/action transaction are implemented and tested against PostgreSQL 17.
- The MCP server is still host-mounted; no live service, AWS task, load balancer, tenant policy record, trust anchor, or revocation consumer was provisioned by this repository change.
- The OAuth `TokenVerifier` and the authenticated SPIFFE bundle/SVID acquisition remain host-supplied adapters.
- A separate downstream executor receipt-verification/side-effect adapter, key/consumer lifecycle operations, external alerting, and independent penetration test remain deployment work.
- No connected production Supabase or AWS resources were changed by this work.
