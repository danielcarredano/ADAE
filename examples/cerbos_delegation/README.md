# Cerbos policy input from signed delegation evidence (proof of concept)

This example uses a signed ADAE delegation chain as input to a [Cerbos](https://github.com/cerbos/cerbos) policy decision. ADAE checks the signatures and the scope narrowing. ADAE also checks that the caller holds the last delegatee key. Cerbos makes the allow or deny decision for each MCP tool call from the verified claims.

Use it in test environments only. ADAE is alpha. It has no independent audit.

## Flow

1. The caller presents a delegation chain and a delegatee proof of possession. Each hop is an `adae-delegation/1` envelope signed with Ed25519. The proof is the existing ADAE `adae-delegatee-pop/1` compact JWS. The full ADAE request path uses the same format.
2. `verify_evidence` checks the chain with `ada_ledger.delegation.verify_delegation_chain`. The trusted root keys and root issuer come from config. So do the audience and resource. Each leaf action of the form `mcp.tools.call:<tool>` is checked. A leaf action passes only if every hop grants it and no child widens its parent. The tools that pass form the verified delegated scope.
3. `verify_caller` checks the proof with `ada_ledger.binding.verify_delegatee_proof`. The key is the `delegatee_signing_key` that the verified chain gives its last hop. The proof must cover this exact tool call. It must be fresh. Its `jti` is accepted once per process. A caller that fails this step is denied before Cerbos is called.
4. `to_cerbos_request` maps the verified claims into a Cerbos `CheckResources` request. It sets `principal.attr.caller_bound` to true.
5. The example posts the request to `/api/check/resources` on the PDP. It allows the call only when Cerbos answers `EFFECT_ALLOW` for `call` on that tool.

The example fails closed. Unverified evidence is denied before Cerbos is called. So is a missing or invalid or replayed proof. A PDP error or an unexpected answer is also a deny.

## Mapping

| Verified claim | Cerbos field |
| --- | --- |
| Leaf delegatee | `principal.id` |
| Fixed role | `principal.roles` = `["adae_delegate"]` |
| Verification result | `principal.attr.adae_verified` |
| Proof of possession verified | `principal.attr.caller_bound` |
| Leaf issuer (the delegator) | `principal.attr.delegator` |
| Root issuer | `principal.attr.root_principal` |
| Root ID | `principal.attr.delegation_root_id` |
| Verified leaf tools | `principal.attr.delegated_tools` |
| Delegated MCP server | `principal.attr.delegated_resources` |
| Earliest `expires_at` in the chain | `principal.attr.delegation_expires_at` (RFC 3339) |
| Latest `not_before` in the chain | `principal.attr.delegation_not_before` (RFC 3339) |
| Envelope digests | `principal.attr.delegation_digests` |
| Tool name | `resource.kind` = `mcp_tool` and `resource.id` = tool |
| MCP server | `resource.attr.server` |
| Tool call | action `call` |

Unverified evidence maps to principal `adae:unverified` with `adae_verified` false. It also gets `caller_bound` false and an empty tool list.

## What the proof of possession proves

A valid proof shows that the caller holds the private key the chain delegates to its last hop. The proof is an EdDSA compact JWS with `typ` `adae-delegatee-pop+jws`. Its `kid` must match that key. It covers one exact tool call. It signs the tenant and the PoP audience. It signs the action `mcp.tools.call:<tool>` with its resource and audience. It signs a digest of the tool arguments and the digest of every hop in the chain. A proof for other arguments is denied. So is a proof for another tool or tenant or chain.

The proof must be fresh. Its lifetime is 60 seconds. It is denied when it has expired. It is denied when its `iat` is more than 5 seconds in the future. It is denied when it is older than 60 seconds.

The proof does not prove a user identity. It proves possession of the delegatee key only. This example does not tie that key to a TLS certificate. The `cnf` binding of the full request path is not used here.

The caller builds the proof with `ada_ledger.binding.create_delegatee_proof`:

```python
proof = create_delegatee_proof(
    signer=delegatee_signer,  # kid must equal the last hop delegatee_signing_key kid
    audience=pop_audience,  # defaults to the delegation audience
    tenant_id=tenant_id,
    action=tool_call_action(tool, arguments, audience=audience, resource=resource),  # from cerbos_input.py
    chain_digests=[delegation_digest(env) for env in chain],
)
```

## Policy

`policies/mcp_tool.yaml` allows `call` on `mcp_tool` for the role `adae_delegate` only when all of these hold:

```yaml
- expr: P.attr.adae_verified == true
- expr: P.attr.caller_bound == true
- expr: R.id in P.attr.delegated_tools
- expr: R.attr.server in P.attr.delegated_resources
- expr: now() < timestamp(P.attr.delegation_expires_at)
```

Everything else falls to the Cerbos default deny. `policies/tests/mcp_tool_test.yaml` is a Cerbos policy test suite. It checks 15 cases. Only the verified and bound agent calling `create_issue` on `mcp://github` is allowed. A verified agent with `caller_bound` false is denied.

## Run against a local Cerbos PDP

From the repository root:

```sh
pip install -e .
docker run --rm -p 3592:3592 \
  -v "$PWD/examples/cerbos_delegation/policies:/policies" \
  ghcr.io/cerbos/cerbos:0.58.0
python examples/cerbos_delegation/cerbos_input.py --demo --pdp http://localhost:3592
```

The demo builds a fresh two-hop chain. `org:example` delegates `create_issue` and `list_issues` to `agent:a`. `agent:a` delegates only `create_issue` to `agent:b`. `agent:b` signs a proof for each call. The expected output is allow for `create_issue` and a Cerbos deny for `list_issues` and `delete_repository`. The demo then shows three local denies. They are a missing proof and a proof by the wrong key and a replayed proof. Cerbos is not called for those.

Run the Cerbos policy tests with the Cerbos image:

```sh
docker run --rm -v "$PWD/examples/cerbos_delegation/policies:/policies" \
  ghcr.io/cerbos/cerbos:0.58.0 compile /policies
```

To check your own call write a config file and a chain file. Also write the proof to a file and the tool arguments to a JSON file. `pop_audience` is optional and defaults to `audience`.

```json
{
  "trusted_root_keys": { "root-key": { "kty": "OKP", "crv": "Ed25519", "kid": "root-key", "x": "..." } },
  "root_issuer": "org:example",
  "audience": "adae://cerbos-demo",
  "resource": "mcp://github",
  "tenant_id": "tenant-example",
  "pop_audience": "adae://cerbos-demo"
}
```

```sh
python examples/cerbos_delegation/cerbos_input.py --config config.json --chain chain.json \
  --tool create_issue --proof proof.jws --arguments arguments.json
```

If an HTTP proxy is set in your shell add `localhost` to `NO_PROXY`.

## What was tested

The Python tests run without network or Cerbos. They use a fake PDP. The Cerbos policy test runs only when a `cerbos` binary is on `PATH`.

The author also ran the demo against a live Cerbos 0.58.0 PDP. That was the release binary for Linux arm64 and not the Docker image. The `cerbos compile` policy suite passed 15 of 15. The demo gave allow for `create_issue` and a Cerbos deny for `list_issues` and `delete_repository`. It gave local denies for a missing proof and a wrong key and a replayed proof. A direct request with `caller_bound` false got `EFFECT_DENY` from the live PDP. The `docker run` commands above were not run.

## Limits

- No revocation check. A revoked delegation still passes until it expires.
- No budgets. No `max_calls` or spend enforcement.
- The replay guard is per process. It lives in memory. It is lost on restart. It is not shared between replicas.
- The proof is not tied to a user identity or to a TLS certificate.
- `caller_bound` is set by this example code. Cerbos does not check the proof itself.
- Cerbos trusts the attributes it is sent. The policy is only as sound as the code that verified the evidence and built the request.
- The decision is not signed or recorded. Cerbos audit logs are separate from ADAE evidence.
- Only `adae-delegation/1` with `mcp.tools.call:<tool>` actions is mapped.
- ADAE is alpha. It has no independent audit.

The ADAE gateway example in `examples/protect_mcp_server` checks revocation and commits the proof nonce and spend in PostgreSQL.

## Tests

`tests/test_cerbos_delegation_example.py` covers these cases.

- The claim mapping including `caller_bound`.
- An in-scope allow with a valid proof.
- A missing proof and a proof by the wrong key. Both are denied without a call to Cerbos.
- A proof for other arguments or another tool. A malformed proof.
- A replayed proof and a stale proof and a proof from the future.
- An out-of-scope tool and a child hop that widens its parent.
- An untrusted root and a tampered hop and an expired chain and an empty chain.
- PDP errors and malformed PDP answers.
- The policy text and the Cerbos policy suite when `cerbos` is on `PATH`.
