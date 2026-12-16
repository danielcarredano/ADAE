# Separately written Go verifier and live SPIRE CI test

> **Scope note:** This is a self-run CI record produced by the maintainer. "Separately written" means the Go verifier was implemented without calling or wrapping the Python reference code; it was written by the same project, not by an independent third party. ADAE has not had an independent third-party audit.

**Validation date:** 2026-12-06  
**Repository revision:** `4ef8b5e208c2e46f5521877cd773dbaa316a7776cb7d476ea87a7783953a5f4d`  
**Pull request:** [#36 — hosted and local model comparison](https://github.com/danielcarredano/ADAE/pull/36)

## GitHub Actions result

All three workflows completed successfully for the revision above:

| Workflow | Run | Result |
|---|---:|---|
| ADAE CI | [run 317](https://github.com/danielcarredano/ADAE/actions/runs/47696036368) | **success** |
| ADAE conformance & red-team | [run 53](https://github.com/danielcarredano/ADAE/actions/runs/47696036560) | **success** |
| CodeQL | [run 54](https://github.com/danielcarredano/ADAE/actions/runs/47696036244) | **success** |

Every step in the main CI test job completed successfully, including the separately written Go verifier, the dedicated revocation conformance/fuzz checks, live SPIRE, CA rollover, package verification, Cloudflare Durable Object tests, and official MCP server conformance. The proof-pack job, quickstart, and delegation walkthrough also passed. The separate conformance/red-team workflow passed with no failed attacks.

The workflow artifacts were uploaded successfully. The main CI run contains `adae-security-evidence-95d263e21675ea1c736595c578d61cd88157cf6cd583e81bd0f2e236f83f5e2e` and `adae-proof-pack-95d263e21675ea1c736595c578d61cd88157cf6cd583e81bd0f2e236f83f5e2e`; the conformance run contains `adae-conformance-evidence-95d263e21675ea1c736595c578d61cd88157cf6cd583e81bd0f2e236f83f5e2e`. GitHub's workflow artifact retention is 14 days for these uploads.

## Separately written Go verifier results

The CI step ran `go mod verify`, `go test -count=1 -race -v ./...`, `go vet ./...`, and the standalone three-hop request verifier. The complete step passed.

The dedicated published revocation corpus checks passed:

| Go conformance corpus | Cases | Result |
|---|---:|---|
| Revocation acknowledgements and freshness | 35 | **35/35 passed** |
| Signed revocation events | 33 | **33/33 passed** |
| Scoped revocation requests | 22 | **22/22 passed** |
| Durable revocation epoch chain | 16 | **16/16 passed** |
| **Total** | **106** | **106/106 passed** |

The separately written Go cross-layer integration test using live SPIFFE mTLS and JWT-SVIDs also passed. It verified that the separate workload identities and the application/delegation binding were accepted by the separately written Go implementation.

Five bounded Go fuzz jobs completed without a failure:

| Fuzzer | Executions |
|---|---:|
| Duplicate-key JSON detector | 17,603 |
| Request parser | 5,642 |
| Signed revocation-event parser | 5,148 |
| Scoped revocation-request parser | 44 |
| Revocation epoch-chain parser | 20 |
| **Total** | **28,457** |

These are bounded CI fuzz runs, not exhaustive fuzzing or a formal proof of parser safety.

## Live SPIRE and dual-layer validation

The CI job downloaded the official SPIRE 1.16.0 Linux archive and verified its pinned SHA-256 before execution. It then started a disposable local SPIRE server and agent, registered two different Unix-UID-attested workload identities, and used the real SPIRE Workload API:

- Inbound server: `spiffe://example.org/ns/production/sa/adae-inbound-server`, UID 2201.
- Outbound client: `spiffe://example.org/ns/production/sa/adae-outbound-client`, UID 2202.

The live test passed mutual TLS with server-side `RequireAndVerifyClientCert`, a three-hop delegation chain, application principal binding, and rejection/ignoring of forged identity headers. The separately written Go cross-layer client passed against the live server, including after CA rotation.

The CA rollover test prepared and activated a new local authority under a new upstream CA, verified an old/new trust overlap, tainted and revoked the old upstream authority, pruned the old root, re-attested the SPIRE node, re-parented both workload registrations, fetched fresh SVIDs, and passed post-rotation mTLS. The current run's machine-readable evidence reports `ca_rollover_in_this_run: true` and the Go cross-layer client/server statuses as passed.

### Durable ADAE certificate revocation

The same CI run also exercised durable certificate-fingerprint revocation with real SPIRE-issued SVIDs. Two requests on the same keep-alive connection were accepted before revocation. ADAE then closed the existing connection immediately; a third request returned 403 before the protected application handler ran. The committed revocation epoch advanced to 1.

**Important protocol distinction:** after that application-level revocation, a fresh TLS handshake still succeeded because this SPIRE 1.16.0 Workload API lab published zero CRLs. ADAE denied the request at its durable authorization/connection-guard layer before protected application code. This test proves ADAE's durable application-level certificate revocation and push teardown; it is not a native TLS-layer CRL rejection test.

### Separate external CRL evidence

The repository also contains a separate, earlier live SPIRE test result at [`live-spire-outbound-crl-revocation-v1.json`](../benchmark-evidence/2026-12-01/live-spire-outbound-crl-revocation-v1.json). That test used a separately distributed, protected-file CRL signed by the disposable SPIRE local X.509 CA and loaded through `PemFileX509CrlProvider`. It verified the CRL signature and issuer match, revoked the actual SPIRE-issued server SVID serial, and observed outbound TLS rejection before any HTTP request reached the server.

That evidence proves ADAE's external CRL-provider path against a real SPIRE-issued SVID. It does **not** prove SPIRE Workload API CRL publication. Both the current 2026-12-06 run and the prior external-CRL run observed zero CRLs in SPIRE Workload API responses. See [X.509 CRL validation](../x509-crl-validation-v1.md) and [outbound workload identity and provider interoperability](../outbound-workload-identity-and-provider-interop-v1.md) for the supported external CRL distribution boundary.

## Remaining external assurance boundaries

The automated Go, PostgreSQL, conformance/red-team, package, quickstart, Cloudflare, MCP, and disposable live-SPIRE CI checks are green for this commit. This establishes a strong reproducible review baseline, not production certification or acceptance by IETF.

Before calling a customer deployment production-ready, the operator still needs to validate its own SPIRE deployment and authoritative CRL distribution/freshness path, run multi-host/key-rotation/recovery drills in the target environment, and complete an independent, third-party security review (none has been performed for ADAE to date). Live vendor executions against AWS Bedrock AgentCore, Microsoft Entra, Google Cloud Workload Identity Federation, and Aembit remain **not run**; the committed provider interoperability plans are not vendor integration results.

The test lab used synthetic identities, temporary keys, local services and disposable databases. No production/customer SPIRE, production CA, production credential, or customer system was used.
