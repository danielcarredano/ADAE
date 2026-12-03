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

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:09f4c82fff9e6397ac2992d6a246d36e775d32ac9e4af3d9f1bf9e7b5d141a1c -->

## What the walkthrough verifies

The setup obtains X.509 credentials for two SPIRE workloads under separate Unix UIDs. A three-hop delegation and a fresh request signature travel over mutual TLS. The restricted PostgreSQL role accepts the action and records its signed v4 receipt.

A second connection carries MCP Streamable HTTP over mutual TLS. The local server pins the registered client's SPIRE certificate and verifies the bearer signature, issuer, audience, tenant mapping and scope with ADAE's OIDC verifier. A different workload certificate with a valid bearer fails before HTTP. The registered client with a token for a different resource gets HTTP 401. With the correct credentials the MCP tool can claim the receipt.

| Fault on the request path | Required result |
| --- | --- |
| Terminate the PostgreSQL backend while its acceptance transaction waits on the tenant lock | Request returns 503; tenant nonce count, receipt count and total reserved spend stay unchanged. |
| Temporarily remove the SPIRE socket before executing an accepted receipt | Fresh identity lookup fails and the adapter receives no call. Restoring the socket allows that receipt to execute. |
| Lose the payment response after the simulated provider applies it | The database records an indeterminate attempt. A retry makes no second adapter call. |
| Revoke the ancestor after acceptance and before the MCP claim | The accepted receipt cannot execute. A fresh signed request also receives a revocation denial. |

## Offline verification

The final step runs in a second container with no network or database socket. It checks event consistency, a synthetic witness checkpoint, the receipt signature and the three signed delegation hops. The separate delegation policy fixes the root, receipt key, tenant, subject, action, resource and audience before any request is submitted. Wrong policies and tampered witnessed evidence must fail.

From the repository root with the package installed:

```sh
out=build/delegation-walkthrough
adae-verify-evidence --consistency-only "$out/evidence.json"
adae-verify-evidence --trust "$out/trust-policy.json" "$out/witnessed-evidence.json"
python examples/delegation_walkthrough/verify_delegation.py "$out" --policy "$out/delegation-policy.json"
```

The last command verifies delegated scope at the time in the signed receipt. It does not reconstruct the complete budget, revocation history or responsibility policy. The generic witness CLI's broader `authorization_verified` field therefore remains false. For an independent evaluation, the reviewer must obtain trust anchors from their own trusted source.

## Scope for independent review

Start with [the threat model](../../docs/threat-model.md). Trace one receipt from signed ingress through `verify_and_consume_http_bundle`, `ada_accept_action_v4`, the MCP execution claim, and the offline verifier. Check which inputs come from the caller, which keys the verifier trusts, and exactly where revocation and a committed side effect become irreversible. Report the revision, environment, observed decision and expected invariant; follow [SECURITY.md](../../SECURITY.md) for confidential findings.

This lab uses real transports inside one disposable container. UID-separated workers obtain credentials; the harness owns both endpoints, the local issuer key, and the synthetic witness. The single-client leaf pin does not implement production certificate rotation. Revocation administration is a test fixture, the adapter has no external effects, and no independent organization operates this issuer or witness. Passing the walkthrough does not constitute an independent audit or approval for production deployment.

<!-- /coderabbit-ai-generated:v1 -->
