# ADAE outbound workload identity and provider interoperability v1

**Status:** implemented locally; live SPIRE validation passed; cloud-provider tenant runs remain gated on provider-side configuration and credentials.

## Scope and separation of duties

ADAE now has an outbound mTLS client that consumes the SPIFFE Workload API using its own workload identity. The inbound listener and outbound client are separate principals:

- Inbound server: `spiffe://example.org/ns/production/sa/adae-inbound-server`
- Outbound client: `spiffe://example.org/ns/production/sa/adae-outbound-client`

The client and server must run as separate workloads. Requesting an outbound SVID from the inbound server process, or vice versa, is not an acceptable deployment pattern. The live lab registered the two identities against distinct Unix UID selectors and ran the processes as UIDs 2201 and 2202.

## Outbound client behavior

`ada_ledger.spiffe_x509_outbound.SpiffeX509OutboundClient`:

1. Reads the caller's X.509-SVID and trust bundle from its own `SpiffeX509WorkloadApiClient`.
2. Atomically publishes a new immutable TLS snapshot when the client SVID, peer trust roots, or CRL set changes.
3. Makes a fresh TLS connection for each request. It does not carry a pooled connection across a certificate or trust update.
4. Requires TLS 1.2 or later, a valid certificate chain, hostname validation, and an end-entity server certificate with `serverAuth` EKU and one SPIFFE URI SAN.
5. Compares the peer SPIFFE URI against the exact configured allowlist before sending HTTP request bytes.
6. Does not automatically follow redirects. Response bodies are bounded (4 MiB by default).
7. Loads private key material into the TLS context through a mode-0600 temporary file in a mode-0700 directory; the temporary files are removed immediately after the TLS context is created.

Use a dedicated Workload API socket/selector identity for each process. For example:

```python
server_workload_api = SpiffeX509WorkloadApiClient(
    socket_path="/run/spire/agent.sock",
    spiffe_id="spiffe://example.org/ns/production/sa/adae-inbound-server",
)

outbound_workload_api = SpiffeX509WorkloadApiClient(
    socket_path="/run/spire/agent.sock",
    spiffe_id="spiffe://example.org/ns/production/sa/adae-outbound-client",
)

outbound = SpiffeX509OutboundClient(
    outbound_workload_api,
    peer_trust_domain="example.org",
    allowed_server_spiffe_ids=(
        "spiffe://example.org/ns/production/sa/adae-inbound-server",
    ),
    require_server_crl=True,
    additional_crl_provider=PemFileX509CrlProvider("/run/adae/pki/spire-crls.pem"),
)
```

The example uses separate application processes. It is not intended to instantiate both principals inside one process.

## CRL distribution and revocation behavior

CRLs received in SPIFFE Workload API X.509-SVID/bundle updates are consumed by the client. An independent CRL source can be provided through `additional_crl_provider`. `PemFileX509CrlProvider` reads a bounded PEM bundle from a regular file, rejects symlinks, rejects group/world-writable files, optionally pins the owner UID, and deduplicates CRLs by SHA-256 fingerprint. OpenSSL performs signature/issuer and validity checks during chain-wide CRL verification.

For destinations where revocation is a hard requirement, set `require_server_crl=True`. In that mode a missing CRL causes startup/refresh to fail closed; do not deploy with the default permissive `False` setting unless the risk decision is explicit. A chain with intermediates needs current CRLs for each issuer in the validated chain when chain-wide checking is enabled.

### Important SPIRE v1.16.0 observation

The live SPIRE v1.16.0 deployment returned **zero CRLs** in its X.509 Workload API responses. The SPIFFE specification makes those CRL response fields optional; SPIRE's Workload API handler in the tested release did not populate them. Consequently, the live leaf-revocation test used a separately distributed CRL signed by the disposable SPIRE local CA and loaded through `PemFileX509CrlProvider`. The CRL revoked the actual server SVID serial and the outbound TLS handshake failed before the server received HTTP bytes. This proves ADAE's external CRL path against a real SPIRE-issued SVID; it does not claim that the Workload API itself distributed that CRL.

Production must connect the CRL provider to an authoritative CA CRL distribution point (or another approved revocation feed), monitor freshness/coverage, and keep `require_server_crl=True` for protected endpoints. Do not extract production CA keys to manufacture CRLs; the local key-store signing step was confined to the disposable SPIRE test environment.

## Live SPIRE validation

Tested with the official SPIRE v1.16.0 Linux amd64 musl archive. Its SHA-256 was checked against GitHub release metadata before execution:

`7bcf5e167151a1fc58293768462b44e155ba8784214582aefa6adf18c633d1d5`

The disposable deployment used:

- Trust domain: `example.org`
- SPIRE server: local SQLite datastore, loopback server endpoint
- SPIRE agent: Unix Workload Attestor
- Server workload selector: `unix:uid:2201`
- Client workload selector: `unix:uid:2202`
- Separate server and client process trees; no shared SPIFFE identity

Results recorded under `docs/benchmark-evidence/2026-12-01/`:

- `live-spire-outbound-identity-v1.json`: independent workload mTLS, CA prepare/activate, serial changes, old-CA taint/revoke, node re-attestation, trust-bundle pruning, and post-prune mTLS.
- `live-spire-outbound-crl-revocation-v1.json`: signature-verified CRL against the real server SVID; client rejection during TLS; no HTTP request delivered.
- `provider-interop-plan-v1.json`: 11 scenario definitions compiled for each of the four target providers; no vendor calls or credentials included.

Repeat the independent-workload handshake against a configured SPIRE agent with:

```bash
.venv/bin/python scripts/check_live_spire_outbound.py \
  --socket /run/spire/agent.sock \
  --server-uid 2201 --client-uid 2202 \
  --server-spiffe-id spiffe://example.org/ns/production/sa/adae-inbound-server \
  --client-spiffe-id spiffe://example.org/ns/production/sa/adae-outbound-client
```

The runner requires root to launch the two isolated UIDs and requires matching workload registrations on the connected agent. For a known revoked test server SVID, supply an approved CRL file and `--expect-revoked` to assert handshake rejection before HTTP delivery.

## Provider interoperability model

`ada_ledger.provider_interop` defines one immutable 11-case scenario corpus and compiles it into provider-specific plans. It keeps each identity protocol distinct instead of pretending every provider accepts the same X.509 certificate:

| Provider | Credential / exchange | Adapter behavior |
| --- | --- | --- |
| AWS Bedrock AgentCore | AgentCore IAM workload identity currently exposes a JWT-SVID path for Gateway (Preview); this is not ADAE's SPIRE X.509-SVID. | Models the Gateway bearer-token target and checks issuer/subject/audience/expiry and no-side-effect denial semantics. |
| Microsoft Entra | SPIRE JWT-SVID with the token-exchange audience `api://AzureADTokenExchange`, exchanged as an OAuth client assertion against the Entra v2 token endpoint. | Builds the RFC-style client-assertion form and pins the federated issuer, subject, and audience requirements. |
| Google Cloud Workload Identity Federation | SPIRE JWT-SVID exchanged through Google Security Token Service; optional service-account impersonation is a separate permission boundary. | Builds the RFC 8693 token-exchange form and requires an exact Workload Identity Pool provider audience. |
| Aembit | Aembit X.509-SVID through Agent Proxy outbound mTLS; Aembit uses its own Credential Provider/CA rather than the ADAE SPIRE CA. | Models X.509 clientAuth/serverAuth, Agent Proxy and destination Server Workload requirements. |

`run_scenario_corpus(adapter, executor)` sends the same ordered scenario contract to an injected provider executor. The executor is deliberately injected so a test cannot silently use a developer workstation credential, create cloud resources, or incur provider charges. `scripts/export_provider_interop_plan.py` exports a credential-free plan. Its defaults are explicit placeholders, not live endpoints.

The 11 scenarios are: valid identity; wrong issuer; wrong subject; wrong audience; expired credential; revoked credential; CA overlap; old CA pruned; revocation immediately before side effect; scope attenuation; and replay of a one-time authorization proof. Deny cases require no external side effect.

## Provider-side gates before live runs

The adapter contracts and request-shape tests are implemented. Live vendor execution is **not marked passed** because this workspace has not been configured with provider tenant identifiers, trust registrations, workload identity issuers, or scoped execution credentials for all four services.

- AgentCore requires the IAM Agent/workload identity preview to be enabled on the Gateway, an SPIFFE workload identity provider/attestation template, and an authorized Gateway target. Verify current preview availability and target support in the AWS account before scheduling live tests.
- Entra requires an app registration and a Federated Identity Credential with the exact SPIRE OIDC issuer, SPIFFE subject, and `api://AzureADTokenExchange` audience, plus least-privilege resource permissions.
- Google requires a Workload Identity Pool/provider, public OIDC discovery/JWKS, exact SPIFFE attribute mapping/condition, and only the minimum optional service-account impersonation grant.
- Aembit requires an Aembit tenant, X.509-SVID Credential Provider/Standalone CA, Agent Proxy v1.31+ configured for outbound mTLS, and a destination Server Workload with certificate authentication. Standalone CA availability may depend on the tenant plan.

Until those prerequisites are supplied and approved, the evidence must remain `live_vendor_results: not-run`. The adapters must not create provider identities, change IAM policies, create application registrations, or send live workload tokens as part of a plan-only run.

## Persistence and platform boundaries

This milestone adds no Supabase schema migration and makes no Supabase production data changes. The connected ADAE Supabase project remained healthy during inspection. No Cloudflare Worker was changed or deployed; the Cloudflare account inspected during this task currently exposed other Workers but no ADAE Worker. The Git branch is isolated as `milestone/outbound-workload-identity-provider-interop-v1`.
