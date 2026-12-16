# Cerbos policy input from signed delegation evidence (proof of concept)

This example uses a signed ADAE delegation chain as input to a [Cerbos](https://github.com/cerbos/cerbos) policy decision. ADAE checks the signatures and the scope narrowing. Cerbos makes the allow or deny decision for each MCP tool call from the verified claims.

Use it in test environments only. ADAE is alpha. It has no independent audit.

## Flow

1. The caller presents a delegation chain. Each hop is an `adae-delegation/1` envelope signed with Ed25519.
2. `verify_evidence` checks the chain with `ada_ledger.delegation.verify_delegation_chain`. The trusted root keys, root issuer, audience and resource come from config. Each leaf action of the form `mcp.tools.call:<tool>` is checked. A leaf action passes only if every hop grants it and no child widens its parent. The tools that pass form the verified delegated scope.
3. `to_cerbos_request` maps the verified claims into a Cerbos `CheckResources` request.
4. The example posts the request to `/api/check/resources` on the PDP. It allows the call only when Cerbos answers `EFFECT_ALLOW` for `call` on that tool.

The example fails closed. Unverified evidence is denied before Cerbos is called. A PDP error or an unexpected answer is also a deny.

## Mapping

| Verified claim | Cerbos field |
| --- | --- |
| Leaf delegatee | `principal.id` |
| Fixed role | `principal.roles` = `["adae_delegate"]` |
| Verification result | `principal.attr.adae_verified` |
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

Unverified evidence maps to principal `adae:unverified` with `adae_verified` false and an empty tool list.

## Policy

`policies/mcp_tool.yaml` allows `call` on `mcp_tool` for the role `adae_delegate` only when all of these hold:

```yaml
- expr: P.attr.adae_verified == true
- expr: R.id in P.attr.delegated_tools
- expr: R.attr.server in P.attr.delegated_resources
- expr: now() < timestamp(P.attr.delegation_expires_at)
```

Everything else falls to the Cerbos default deny. `policies/tests/mcp_tool_test.yaml` is a Cerbos policy test suite. It checks 12 cases. Only the verified agent calling `create_issue` on `mcp://github` is allowed.

## Run against a local Cerbos PDP

From the repository root:

```sh
pip install -e .
docker run --rm -p 3592:3592 \
  -v "$PWD/examples/cerbos_delegation/policies:/policies" \
  ghcr.io/cerbos/cerbos:0.58.0
python examples/cerbos_delegation/cerbos_input.py --demo --pdp http://localhost:3592
```

The demo builds a fresh two-hop chain. `org:example` delegates `create_issue` and `list_issues` to `agent:a`. `agent:a` delegates only `create_issue` to `agent:b`. The expected output is allow for `create_issue` and deny for `list_issues` and `delete_repository`.

Run the Cerbos policy tests with the Cerbos image:

```sh
docker run --rm -v "$PWD/examples/cerbos_delegation/policies:/policies" \
  ghcr.io/cerbos/cerbos:0.58.0 compile /policies
```

To check your own chain write a config file and a chain file:

```json
{
  "trusted_root_keys": { "root-key": { "kty": "OKP", "crv": "Ed25519", "kid": "root-key", "x": "..." } },
  "root_issuer": "org:example",
  "audience": "adae://cerbos-demo",
  "resource": "mcp://github"
}
```

```sh
python examples/cerbos_delegation/cerbos_input.py --config config.json --chain chain.json --tool create_issue
```

If an HTTP proxy is set in your shell add `localhost` to `NO_PROXY`.

## What was tested

The Python tests run without network or Cerbos. They use a fake PDP. The Cerbos policy test runs only when a `cerbos` binary is on `PATH`.

The author also ran the demo against a live Cerbos 0.58.0 PDP. That was the release binary for Linux arm64 and not the Docker image. The `cerbos compile` policy suite passed 12 of 12. The demo gave allow for `create_issue` and deny for `list_issues` and `delete_repository`. The `docker run` commands above were not run.

## Limits

- No revocation check. A revoked delegation still passes until it expires.
- No nonce or replay check. No `max_calls` or spend enforcement.
- No caller binding. The principal ID comes from the leaf delegatee in the evidence. Nothing proves the caller holds the leaf delegatee key. Bind it to the authenticated caller before relying on the decision.
- Cerbos trusts the attributes it is sent. The policy is only as sound as the code that verified the evidence and built the request.
- The decision is not signed or recorded. Cerbos audit logs are separate from ADAE evidence.
- Only `adae-delegation/1` with `mcp.tools.call:<tool>` actions is mapped.
- ADAE is alpha. It has no independent audit.

The ADAE gateway example in `examples/protect_mcp_server` checks revocation and commits nonce and spend in PostgreSQL.

## Tests

`tests/test_cerbos_delegation_example.py` covers the claim mapping, an in-scope allow, an out-of-scope tool, a child hop that widens its parent, an untrusted root, a tampered hop, an expired chain, an empty chain, PDP errors and malformed PDP answers.
