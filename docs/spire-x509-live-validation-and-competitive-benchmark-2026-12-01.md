# ADAE SPIRE X.509 integration and public benchmark record — 2026-12-01

## Status and scope

This record covers the local ADAE 0.20.0 worktree on 2026-12-01. It is implementation and verification evidence, not a production deployment, security certification, or proof that ADAE outperforms a commercial product.

## SPIFFE Workload API implementation

ADAE now has a second asynchronous client in `src/ada_ledger/spiffe_x509_workload_api.py` for the official SPIFFE Workload API X.509-SVID profile:

- Streams `FetchX509SVID` and `FetchX509Bundles` over the local Unix-domain socket.
- Sends the mandatory `workload.spiffe.io: true` gRPC metadata on every Workload API request.
- Validates the configured SPIFFE ID, leaf URI SAN, leaf constraints and client-auth EKU, private/public key correspondence, certificate path, trust-domain bundles, and certificate validity interval.
- Parses DER certificate chains and CRLs; validates CRL signatures, time windows, issuer matching, and serial-number revocation when a suitable CRL is published.
- Replaces each complete stream snapshot rather than merging partial updates. Omitted trust domains and CRLs are removed; a redacted SVID is erased. A `PermissionDenied` status immediately erases all SVID or bundle material from that stream.
- Uses bounded reconnect backoff and a short last-good-state grace only for ordinary stream interruption. Once that grace expires, identity and trust lookups fail closed.

The production runtime can own this optional client when `ADAE_SPIFFE_X509_SVID_ID` is set alongside `ADAE_SPIFFE_WORKLOAD_API_SOCKET`. This retrieves and validates current X.509 material. It does **not** dynamically replace Anycorn's already-bound server listener certificate or trust store; the inbound mTLS listener still requires a controlled restart when its configured certificate/key/CA file changes. The X.509 Workload API client is not yet wired into a dynamic listener hot-reload adapter.

### Relevant configuration

```text
ADAE_SPIFFE_WORKLOAD_API_SOCKET=/run/spire/sockets/agent.sock
ADAE_SPIFFE_X509_SVID_ID=spiffe://example.org/ns/prod/sa/adae-gateway
```

The X.509 identity must be a workload SPIFFE ID (not a bare trust-domain ID), and the socket path must be absolute. The same socket can serve the JWT and X.509 clients. Existing JWT settings remain in force.

### Live SPIRE test

ADAE was tested against a disposable, locally bootstrapped **official SPIRE v1.16.0** server and agent, using the official Linux amd64 release archive and its published SHA-256 checksum. The agent exposed the real Workload API Unix socket at `/tmp/spire-1.16.0/lab/agent.sock`; a synthetic workload was registered as `spiffe://example.org/ns/production/sa/adae-gateway`.

Observed results:

- `FetchX509SVID` returned a cert/key pair that ADAE checked against the SPIFFE URI SAN and X.509 chain; one leaf and one trust anchor were reported.
- `FetchJWTBundles` and `FetchJWTSVID` returned a JWT-SVID for audience `adae-live-integration`; ADAE verified its signature and SPIFFE subject using the fetched bundle.
- A live run exposed the mandatory Workload Endpoint metadata requirement. ADAE now sends `workload.spiffe.io: true` for both JWT and X.509 RPCs, and test servers assert the metadata.
- SPIRE v1.16.0's observed JWT-only bundle omitted a `use` attribute. The JWT Workload API path normalizes an absent use to `jwt-svid` because that endpoint is scoped to JWT-SVID keys; it rejects an explicit different use. Generic/on-disk bundle verification remains strict.
- The live SPIRE configuration published zero CRLs. CRL signature/revocation behavior is therefore covered by synthetic signed-CRL tests, **not by the live SPIRE run**.

A reusable check is provided at `scripts/check_live_spire_identity.py`:

```bash
ADAE_SPIFFE_WORKLOAD_API_SOCKET=/run/spire/sockets/agent.sock \
ADAE_SPIFFE_X509_SVID_ID=spiffe://example.org/ns/prod/sa/adae-gateway \
ADAE_SPIFFE_JWT_AUDIENCE=adae://mcp-gateway \
python scripts/check_live_spire_identity.py
```

It prints identity IDs, bundle/SVID generations, chain/anchor counts and the JWT key ID only; it does not print tokens or private-key material.

## Verification results

The complete `scripts/run_verification.sh` pipeline was run against a fresh, disposable **PostgreSQL 17.12** database on the local sandbox. It included repository-wide compilation, Ruff, the entire Python/PostgreSQL test suite, warm-ups, and three measured repetitions of each conformance profile.

| Gate | Result |
|---|---:|
| Complete Python + PostgreSQL tests | **309 passed**, 0 failed, 29.71 s |
| Ruff (repository-wide) | Passed |
| Python compile checks | Passed |
| SPIFFE JWT-SVID | 22/22 per repetition; 3 repetitions |
| Delegation chain | 29/29 per repetition; 3 repetitions |
| Cross-layer identity binding | 17/17 per repetition; 3 repetitions |
| Revocation freshness | 35/35 per repetition; 3 repetitions |
| Aggregate profile executions | **309/309 passed**, 0 failed, 0 adapter errors |

### Local reference-verifier timings

| Profile | p50 | p95 | p99 |
|---|---:|---:|---:|
| SPIFFE JWT-SVID | 0.121 ms | 0.375 ms | 0.711 ms |
| Delegation chain | 0.336 ms | 0.603 ms | 0.981 ms |
| Cross-layer binding | 0.158 ms | 0.494 ms | 0.682 ms |
| Revocation freshness | 0.030 ms | 0.218 ms | 0.806 ms |

These are sequential, in-process reference-verifier timings from a local sandbox. They exclude network calls, hosted identity services, cloud ingress, database round trips inside a request, concurrency, durable external side effects, and vendor infrastructure. They are not production latency or a vendor-to-vendor benchmark.

## Official MCP conformance results

The pinned public runner `@modelcontextprotocol/conformance@0.1.11` was run against ADAE's loopback Streamable HTTP host using synthetic test-only auth and a side-effect-forbidden backend.

| Suite | Scenarios run | Fully passing scenarios | Failed scenarios | Individual check results |
|---|---:|---:|---:|---:|
| Active | 30 | 9 | 21 | 11 passed / 21 failed (32 total) |
| All (including pending) | 32 | 9 | 23 | 11 passed / 23 failed, plus 4 informational and 2 warnings (40 checks total) |

Passing scenarios included server initialization, ping, tool listing, simple text tool results, tool error results, multiple SSE streams, and DNS-rebinding protection. Most failed scenarios exercise capabilities ADAE's narrow authorization server does not currently implement or expose as fixtures: logging-level changes, completion, sample image/audio/resource tool results, progress notifications, sampling and elicitation, concrete resource fixtures/subscriptions, and concrete prompt fixtures. The pending SSE polling/reconnect scenario also expected a special `test_reconnection` fixture tool that this host does not expose; the runner reported missing recommended SSE priming/retry fields. This is **not** full MCP conformance. ADAE's product scope is a constrained authorization/execution service, not a general-purpose MCP server implementing every optional content, prompt, completion and client-interaction feature. Scenario and assertion-level details are preserved in `benchmark-evidence/2026-12-01/mcp-conformance-summary.json`.

The full suite was retained as a gap-finding run rather than reporting only the passing scenarios. The detailed run summaries are checked into `benchmark-evidence/2026-12-01/`; they are not customer-facing compliance certificates.

## Public product comparison: documented capabilities vs tests executed

The following comparison uses publicly available product documentation. Only the SPIRE entry was exercised as an external live implementation in this benchmark. The commercial products below are **not marked passed or failed** because no isolated vendor tenant, versioned fixture, and adapter credentials were provisioned for this run.

| Platform | Publicly documented scope | Test status in this run |
|---|---|---|
| SPIRE | Open-source SPIFFE Workload API issuer/agent and workload identity distribution | **Live integration executed** against SPIRE v1.16.0 for X.509-SVID and JWT-SVID retrieval/validation; no CRL was published in this test config |
| AWS Bedrock AgentCore Identity | Agent workload identities, authentication/authorization and credential providers for agent applications | Not executed; no AgentCore identity resource/test tenant was provisioned |
| Microsoft Entra Agent ID | Agent identity lifecycle, ownership/sponsorship, governance, Conditional Access and network/access protection | Not executed; no Entra tenant test identity or application was provisioned |
| Google Cloud Agent Identity | SPIFFE-based agent identity mapped into Google Cloud IAM principals and resource identity | Not executed; no Google Cloud Agent Identity resource or test project was provisioned |
| Aembit MCP Identity Gateway | MCP proxy, per-request token validation and access-policy evaluation, credential exchange and audit visibility | Not executed; no Aembit tenant/gateway or approved downstream fixture was provisioned |

A fair product comparison still needs one approved test tenant per vendor and a common adapter implementing the same neutral scenarios: identity issuance/rotation, wrong issuer/audience/subject, token theft or replay, delegated-scope attenuation, parent/child revocation, policy changes between authorize and execute, credential exchange, denied execution side effects, and audit/evidence retrieval. Results must record product version, tier, region, configuration, API path, scenario corpus hash, latency boundary and test permissions. A public product page is not a test result, and ADAE's 309 successful self-authored vectors do not show that it outperforms any vendor.

## Next interoperability gates

1. Wire refreshed SPIRE X.509 material into an outbound mTLS client adapter; test the inbound SNI listener CA-overlap/prune/rollback sequence against a live SPIRE CA under sustained load and with multiple independently attested client workloads.
2. Test a live SPIRE policy change that redacts/removes a bundle/SVID and observe real `PermissionDenied`/snapshot behavior end-to-end. The immediate erasure behavior currently has deterministic in-process gRPC regression tests.
3. Run signed CRL tests through a real SPIRE deployment configured to publish a CRL; define customer policy for absent, stale and revoked CRLs. OCSP is not implemented.
4. Implement and test the separately versioned WIMSE Workload Identity Token profile before claiming WIMSE conformance. The current RFC 9421 evidence signature module is not itself a WIMSE implementation.
5. Add AWS, Entra, Google and Aembit adapters only in explicitly approved isolated environments, then rerun the exact same scenario corpus against each system.

## References

- [SPIFFE Workload API specification](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/)
- [SPIFFE Workload Endpoint specification](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_endpoint/)
- [SPIRE releases](https://github.com/spiffe/spire/releases)
- [AWS Bedrock AgentCore Identity](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/identity.html)
- [Microsoft Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/)
- [Google Cloud Agent Identity](https://docs.cloud.google.com/iam/docs/agent-identity-overview)
- [Aembit MCP Identity Gateway](https://docs.aembit.io/user-guide/deploy-install/mcp-identity-gateway/)
- [WIMSE HTTP Message Signatures draft -09](https://datatracker.ietf.org/doc/draft-ietf-wimse-http-signature/)
- [WIMSE HTTP signature test vectors draft -00](https://datatracker.ietf.org/doc/draft-miao-wimse-http-signature-test-vectors/)

## Follow-on milestone — SNI TLS rotation (2026-12-01)

The subsequent milestone added the Anycorn SNI context router and the current-snapshot peer-verification path. Each handshake is pinned to one complete immutable generation; the current ASGI gate rechecks the client identity against the latest peer trust roots and CRLs. The configured SNI name must exactly match the DNS SAN on the SPIRE server SVID, and its SPIFFE URI SAN must match the configured server workload ID. The router requires client certificates and maintains bounded CA-selection hints while the selected generation's SSLContext and request gate enforce current trust.

**Live interoperability:** `scripts/check_live_spire_tls_rotation.py` passed against a disposable official SPIRE v1.16.0 server/agent and Anycorn 0.20.1. It used a synthetic workload with SPIFFE ID `spiffe://example.org/ns/production/sa/adae-gateway` and DNS SAN `adae.example.org`. The server certificate was loaded from the Workload API, selected by SNI, and used in a successful mTLS request; the ASGI request contained the verified SPIFFE peer and transport connection binding. A second connection without a client certificate was terminated during handshake with `PEER_DID_NOT_RETURN_A_CERTIFICATE`. This disposable SPIRE environment published no CRLs and used one synthetic identity for both client and server roles. See `benchmark-evidence/2026-12-01/live-spire-anycorn-tls-rotation.json`.

**Final full verification:** fresh PostgreSQL 17.12, `scripts/run_verification.sh`, 318 Python/PostgreSQL tests passed, repository-wide Ruff and compile passed, and 309/309 profile-vector executions passed across three repetitions (22 JWT-SVID, 29 delegation, 17 cross-layer binding, 35 revocation-freshness per repetition). Aggregate timing report: `benchmark-evidence/2026-12-01/rotation-benchmark-summary.json`. The four profile timings are sequential in-process reference-verifier measurements; they do not include network or hosted listener latency.

The new rotation tests also exercise CA overlap with old and new clients, server SVID switch, pruning the old CA, rejection of old-root clients, no-SNI rejection, permission-denied fail-closed, safe rollback only while the previous certificate remains current-trust-valid, and signed-CRL revocation of peer/server identities. These synthetic socket tests do not replace a live SPIRE CA rollover or customer CRL publication test.


## Follow-on live test — independent SPIRE workloads (2026-12-02)

A fresh disposable SPIRE v1.16.0 server and agent were bootstrapped on 2026-12-02 using the official Linux amd64 release archive. The downloaded archive's published SHA-256 was verified before execution. ADAE's repeatable runner issued two distinct workload SVIDs using Unix UID attestation:

- Server: `spiffe://example.org/ns/production/sa/adae-inbound-server`, process UID 2201, DNS SAN `localhost`.
- Client: `spiffe://example.org/ns/production/sa/adae-outbound-client`, process UID 2202.

The client connected to the server with mTLS. The server verified the client's SPIFFE identity and certificate; the client verified the server's SPIFFE identity and certificate. The protected test request returned HTTP 200. Both workers exited successfully, and the run explicitly verifies that the client and server do not share an identity.

The machine-readable evidence, including certificate fingerprints, serials, identity IDs, the verified release checksum, and explicit limitations, is in [`live-spire-independent-workloads-v1.json`](benchmark-evidence/2026-12-02/live-spire-independent-workloads-v1.json).

Reproduce on an isolated Linux host with Docker not required, root privileges, and the Python project extras installed:

```bash
scripts/run_live_spire_independent_workloads.sh
```

The script downloads and checksum-verifies the pinned official SPIRE v1.16.0 archive, creates a disposable local server and agent, registers the two UID-selected workloads, runs the real ADAE Workload API/mTLS harness, writes a JSON report under `build/verification/`, and removes the temporary SPIRE lab and private keys on exit. It does not contact a customer or hosted identity system.

**Scope limitation:** this run exercised independent workload issuance and mTLS, not SPIRE CA rollover or SPIRE-published CRLs. The Workload API returned zero CRLs. Those remain distinct integration gates; the separate signed-CRL file-provider test is not evidence of SPIRE CRL publication.

## Live SPIRE upstream CA rollover and trust-root pruning (2026-12-02)

The repeatable disposable SPIRE runner was extended to exercise the real **upstream-authority** lifecycle (not the local-authority taint path, which SPIRE does not permit when an upstream plugin is configured). Against the checksum-pinned official SPIRE v1.16.0 release, the runner captures old X.509-SVIDs for two independent UID-selected workloads, replaces the disk upstream CA pair, prepares and activates a new SPIRE local signing authority, then taints and revokes the old upstream authority.

The live Workload API trust bundle contained **two roots during overlap** and **one new root after revocation/pruning**. The old node registration was discarded with its transient agent state; a new agent node identity was issued against the new-only bundle, and both server/client workload entries were re-parented to it while preserving their SPIFFE IDs, Unix UID selectors and 900-second X.509 TTLs (the client also retains a 900-second JWT-SVID TTL). The runner waits for both new workload snapshots before probing.

After pruning, three separate real TLS tests passed:

1. The old client SVID/key was presented to a server trusting only the new bundle. The server did not dispatch any HTTP request to its handler (zero requests observed); the old credential was rejected before application processing.
2. The new client SVID/key completed mTLS, the server verified the expected client SPIFFE ID, and the protected probe returned HTTP 200.
3. A new client, trusting only the new CA, connected to a server still presenting its old SVID. The client reported `SSLCertVerificationError` (`unable to get local issuer certificate`) and no HTTP request reached that old server.

The separately written Go cross-layer verifier was also run again after rotation using fresh Workload API credentials; the JWT-SVID, X.509-SVID, mTLS peer, three-hop ADAE chain and application-principal binding passed with HTTP 200. The fixed lab application principal remains `agent:c`; this is not a live OAuth exchange.

Machine-readable evidence:
- [Complete Go/SPIRE/CA-rotation run](benchmark-evidence/2026-12-02/live-spire-go-ca-rotation-v1.json)
- [Focused CA rollover and post-prune TLS probes](benchmark-evidence/2026-12-02/live-spire-ca-rotation-v1.json)

The normal runner path removed the temporary server, agent, sockets, captured SVID private keys and data directory after the run. No hosted/customer trust domain or cloud credentials were used. **Boundary:** the Workload API published zero CRLs. This validates CA trust-root rollover/pruning and rejection of old-root credentials; it does not validate SPIRE-published CRL/leaf revocation, OCSP, ADAE cascading-revocation propagation, or customer multi-node/federated operation.
