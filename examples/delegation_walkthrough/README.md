<!-- coderabbit-ai-generated:v1 -->

# Local delegation walkthrough

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:c9bd17f9120671361e6cdf6a118f26b2144c301cadea03e307ebcc66bf3dd4d2 -->

From a checkout with a Linux x86-64 Docker Engine, Make, Bash, curl and `sha256sum`, run:

<!-- /coderabbit-ai-generated:v1 -->

```sh
make delegation-walkthrough
```

The first run downloads container dependencies and a checksum-verified SPIRE 1.16.0 archive. The example runs the SPIRE server and agent and a PostgreSQL 17 database in disposable, network-disabled containers. It cleans up the containers and volumes. Results appear in `build/delegation-walkthrough/`.

## What happens

1. Two separate UID-attested SPIRE workloads obtain X.509 SVIDs; the client workload also obtains a JWT-SVID and its trust bundle.
2. A client and server perform mTLS. A request signed by the terminal key of a three-hop Ed25519 delegation is verified against the authenticated TLS peer and JWT-SVID; the v4 PostgreSQL path reserves the action using a restricted service role.
3. ADAE's MCP `adae_execute_action` tool invokes the execution gateway and a simulated payment adapter once. The lab then revokes the ancestor delegation, acknowledges the event and submits a fresh signed request. It asserts the request is denied and the adapter count remains one.
4. The execution bundle, signed receipt, public receipt key, synthetic witness checkpoint and public witness trust policy are exported. A separate container with `--network none` verifies the receipt signature and its action/tenant binding, checks execution-event consistency, verifies the witness checkpoint, and rejects tampered evidence.

Output files are `evidence.json`, `signed-receipt.json`, `witnessed-evidence.json` and `trust-policy.json`. The keys in these files are **public test keys**. The ephemeral private keys and SPIRE data are deleted after the run. To verify a copied export with the installed ADAE CLI, run:

```sh
adae-verify-evidence --consistency-only evidence.json
adae-verify-evidence --trust trust-policy.json witnessed-evidence.json
```

## Boundaries

This is a lab harness, not a production server. The TLS client and server run inside the lab process using credentials fetched by separate UID-attested workers. The signed HTTP request crosses a real mTLS connection; the MCP tool call is an in-process MCP client with a synthetic host-authenticated principal, not an external OAuth or MCP transport integration. The simulated payment never calls a payment provider. The revocation event and acknowledgement use test fixtures and do not demonstrate external revocation-authority governance.

The receipt signer and witness are generated in the same lab. Their public keys are included for reproducibility and must not be treated as independent trust anchors. Witness authentication verifies the exported bundle against the synthetic checkpoint; the CLI reports `authorization_verified: false`. It does not establish independent witness operation, historical authorization verification, a real payment, or legal liability. CA rollover, native SPIRE CRL publication, outages, and production deployment are outside this walkthrough; see the repository's proof pack and verification status for their respective coverage.
