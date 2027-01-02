# ContextForge tool_pre_invoke plugin from signed delegation evidence (proof of concept)

This example is a native plugin for [IBM ContextForge](https://github.com/IBM/mcp-context-forge). It runs on the `tool_pre_invoke` hook. It reads ADAE delegation evidence from HTTP headers. It verifies that evidence with ADAE. It allows the tool call only when the tool and its arguments are inside the delegated scope. Every other case is blocked with a stable violation code.

Use it in test environments only. ADAE is alpha. It has no independent audit. One maintainer wrote it. ContextForge maintainers have not reviewed it.

## Files

| File | Purpose |
| --- | --- |
| `adae_tool_gate.py` | The check itself. It has no ContextForge dependency. |
| `adae_contextforge_plugin.py` | The ContextForge plugin class `AdaeDelegationPlugin` and a demo. |
| `plugins/config.yaml` | A sample plugin config entry. |
| `requirements.in` | Lock inputs. |
| `requirements.txt` | The hash-pinned lock for Python 3.11. It pins `cpex==0.1.4`. |

## Why headers and not arguments

ADAE signs the tool arguments. The delegatee proof covers a digest of the exact arguments. Evidence inside the arguments would change that digest. It would also reach the upstream MCP server unless a plugin stripped it. So the caller sends the evidence in three headers and the arguments stay untouched.

| Header | Value |
| --- | --- |
| `X-ADAE-Delegation` | The `adae-delegation/1` chain as unpadded base64url of its JCS bytes. Required. |
| `X-ADAE-Delegatee-Proof` | The `adae-delegatee-pop/1` compact JWS for this one call. Required. |
| `X-ADAE-Argument-Constraints` | The `adae-argument-constraints/1` sidecar chain in the same encoding. Required by default. |

Header names are matched without regard to case. Two spellings of one evidence header are rejected. ContextForge must pass these headers through to the plugin. The gateway header passthrough settings control this.

## Flow

1. The plugin reads the headers from `extensions.http`. This needs the `read_headers` capability in the plugin config. Without it cpex hides the headers and every call is blocked as missing. The plugin falls back to the deprecated `payload.headers` field.
2. A missing chain is blocked. A chain that is not canonical base64url JSON is blocked. A header above `max_header_bytes` is blocked.
3. The leaf hop must grant `mcp.tools.call:<tool>`. Otherwise the tool is out of scope.
4. `ada_ledger.delegation.verify_delegation_chain` checks each signature and the trusted root. It checks the root issuer and the audience and the resource. It checks the validity window. It checks that no hop widens its parent.
5. `ada_ledger.argument_constraints.verify_argument_constraints_chain` checks the signed sidecars and the call arguments. The sidecar tool key is the action string `mcp.tools.call:<tool>`. This matches the ADAE request path.
6. `ada_ledger.binding.verify_delegatee_proof` checks that the caller holds the last delegatee key. The proof must cover this tool and these exact arguments and this chain. It must be fresh.
7. The proof `jti` is accepted once per process.

An allow returns `continue_processing=True`. The verified claims go into the result metadata under `adae`. They also go into `context.state["adae"]`. A block returns `continue_processing=False` with a `PluginViolation`. The violation sets `http_status_code` to 403. Any exception inside the check is also a block. A bad plugin config raises at load time so the plugin never runs half configured.

## Violation codes

| Code | Meaning |
| --- | --- |
| `ADAE_ATTESTATION_MISSING` | No delegation chain header. |
| `ADAE_ATTESTATION_MALFORMED` | The chain or sidecar header is not valid. |
| `ADAE_TOOL_OUT_OF_SCOPE` | The leaf hop does not grant this tool. |
| `ADAE_DELEGATION_EXPIRED` | A hop is expired or not yet valid. |
| `ADAE_DELEGATION_INVALID` | A signature or the root or the narrowing check failed. |
| `ADAE_ARGUMENT_CONSTRAINTS_MISSING` | No sidecar header while the config requires one. |
| `ADAE_ARGUMENTS_OUT_OF_SCOPE` | The arguments break the signed constraints or a sidecar is invalid. |
| `ADAE_PROOF_MISSING` | No delegatee proof header. |
| `ADAE_PROOF_INVALID` | The proof did not verify for this exact call. |
| `ADAE_PROOF_REPLAYED` | The proof `jti` was already used in this process. |
| `ADAE_INTERNAL_ERROR` | The check raised an unexpected error. |

## Configure

Copy the entry in `plugins/config.yaml` into the gateway plugin config. Put this directory on `PYTHONPATH` so that `adae_contextforge_plugin.AdaeDelegationPlugin` imports. Replace the trust inputs with your own.

```yaml
- name: "AdaeDelegationGate"
  kind: "adae_contextforge_plugin.AdaeDelegationPlugin"
  hooks: ["tool_pre_invoke"]
  mode: "enforce"
  on_error: "fail"
  priority: 10
  capabilities: ["read_headers"]
  config:
    trusted_root_keys:
      root-key: { kty: "OKP", crv: "Ed25519", kid: "root-key", x: "..." }
    root_issuer: "org:example"
    audience: "adae://contextforge-gateway"
    resource: "mcp://github"
    tenant_id: "tenant-example"
    require_argument_constraints: true
    max_header_bytes: 32768
```

The ContextForge docs name the blocking mode `enforce`. cpex 0.1.4 reads `enforce` as `sequential`. `pop_audience` is optional and defaults to `audience`. All trust inputs come from config. The request never supplies them.

## Caller side

The caller builds the proof for each call and sends the headers.

```python
from adae_tool_gate import build_evidence_headers, tool_call_action
from ada_ledger.binding import create_delegatee_proof
from ada_ledger.delegation import delegation_digest

proof = create_delegatee_proof(
    signer=delegatee_signer,  # kid equals the last hop delegatee_signing_key kid
    audience=audience, tenant_id=tenant_id,
    action=tool_call_action(tool, arguments, audience=audience, resource=resource),
    chain_digests=[delegation_digest(env) for env in chain],
)
headers = build_evidence_headers(chain, proof, argument_constraints)
```

## Run

From the repository root:

```sh
python -m pip install --only-binary=:all: --require-hashes -r examples/contextforge_plugin/requirements.txt
python -m pip install --no-build-isolation --no-deps -e .
ADAE_REQUIRE_CPEX=1 pytest -q tests/test_contextforge_plugin_example.py
cd examples/contextforge_plugin && python adae_contextforge_plugin.py --demo
```

The demo builds a fresh two-hop chain. `org:example` delegates `create_issue` and `list_issues` to `agent:a`. `agent:a` delegates only `create_issue` to `agent:b`. The signed constraints allow only the title `demo`. The demo prints one allow and three blocks. The blocks are an argument out of scope and a tool out of scope and a missing attestation.

## What was tested

The tests use the real `cpex` package. No stubs are used. They were run against cpex 0.1.4 from PyPI on Python 3.11 and 3.12. The lock pins that version with hashes.

- The core check runs in the main CI job without cpex. Those tests always run.
- The plugin tests need cpex. They are skipped in the main CI job. The `contextforge-example` CI job installs the lock and sets `ADAE_REQUIRE_CPEX=1`. A missing cpex then fails the job.
- One test loads `plugins/config.yaml` into the real cpex `PluginManager`. It invokes the `tool_pre_invoke` hook with headers in `extensions.http`. It checks one allow and two blocks.
- One test removes the `read_headers` capability. The call is then blocked as missing.

The plugin was not run inside a full ContextForge gateway. Header passthrough from a real client was not tested.

## Dependency note

cpex requires `orjson>=3.11.7`. On 2026-12-18 pip-audit reported four advisories for orjson 3.13.0. They are PYSEC-2026-4403 and PYSEC-2026-4404 and PYSEC-2026-4405 and PYSEC-2026-4406. No fixed orjson release existed on that date. The CI job ignores those four IDs by name and fails on any other finding. The ADAE check parses the evidence headers with the standard `json` module. cpex itself may use orjson elsewhere. Review this before any wider use.

## Limits

- No revocation check. A revoked delegation still passes until it expires.
- No call count or spend enforcement. `max_calls` and `max_spend_minor` are not enforced here.
- The replay guard is in memory and per process. It is not shared between gateway workers or replicas. It is lost on restart.
- The proof is not tied to a TLS certificate or to the gateway user session.
- The tenant comes from config. It is not read from the ContextForge request context.
- The decision is not signed or recorded as ADAE evidence. ContextForge logs are separate.
- Only `adae-delegation/1` with `mcp.tools.call:<tool>` actions is supported.
- This is aligned with NIST proposed tenets for agent identity and scope narrowing. It is not a compliance claim.
- ADAE is alpha. It has no independent audit. Responsibility for any deployment stays with the operator.

The ADAE gateway example in `examples/protect_mcp_server` checks revocation and commits the proof nonce and spend in PostgreSQL.

## Tests

`tests/test_contextforge_plugin_example.py` covers these cases.

- An in-scope tool with in-scope arguments is allowed.
- An out-of-scope tool is blocked. A child hop that widens its parent is blocked.
- Out-of-scope arguments are blocked.
- A missing chain or proof or sidecar is blocked.
- An expired chain and a chain that is not yet valid are blocked.
- A tampered hop and a tampered sidecar and an untrusted root are blocked.
- A proof by the wrong key or for other arguments is blocked. A stale or malformed or replayed proof is blocked.
- Malformed headers and repeated headers are blocked.
- A bad plugin config is rejected.
- The plugin returns a `PluginViolation` with the code and a 403 status.
- An internal error is blocked.
- The sample config loads in the cpex `PluginManager` and gates calls.
