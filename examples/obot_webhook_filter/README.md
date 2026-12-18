# Obot webhook filter (proof of concept)

This example checks ADAE delegation chains on MCP tool calls that pass through the [Obot](https://github.com/obot-platform/obot) MCP gateway. It uses the Obot [HTTP webhook filter contract](https://docs.obot.ai/functionality/filters/#http-based-filters).

Use it in test environments only. ADAE is alpha. It has no independent audit.

## What it does

1. It verifies the `X-Obot-Signature-256` HMAC when a secret is set.
2. It passes every message that is not `tools/call`.
3. It reads a signed ADAE delegation chain from `params._meta["adae/delegation_chain"]`.
4. It verifies the chain with `ada_ledger.delegation.verify_delegation_chain`. The trusted root keys and root issuer come from config. The required action is `mcp.tools.call:<tool name>`. The audience and resource come from config.
5. It requires a delegatee proof of possession in `params._meta["adae/delegatee_proof"]`. This is the existing ADAE `adae-delegatee-pop/1` proof. The full ADAE request path uses the same format. The filter checks it with `ada_ledger.binding.verify_delegatee_proof`. The key is the `delegatee_signing_key` that the verified chain gives its last hop.
6. It accepts each proof `jti` once. A second use is denied as `DELEGATEE_PROOF_REPLAYED`.
7. It answers 200 to accept or 403 to reject. The body holds a stable reason code and a record ID.
8. It signs every decision as a compact JWS (`typ` `adae-obot-filter-decision+jws`) and appends it to a JSON Lines file. Anyone with the record public key can verify a record later with `ada_ledger.receipts.verify_jws`.

## What the proof of possession proves

A valid proof shows that the caller holds the private key the chain delegates to its last hop. The proof is an EdDSA compact JWS with `typ` `adae-delegatee-pop+jws`. Its `kid` must match that key. It covers one exact tool call. It signs the tenant and the PoP audience. It signs the action `mcp.tools.call:<tool>` with its resource and audience. It signs a digest of the tool arguments and the digest of every hop in the chain. A proof for other arguments is denied. So is a proof for another tool or tenant or chain.

The proof must be fresh. Its lifetime is 60 seconds. It is denied when it has expired. It is denied when its `iat` is more than 5 seconds in the future. It is denied when it is older than 60 seconds.

The proof does not prove who the Obot user is. It proves possession of the delegatee key only. The filter does not tie that key to the Obot session or to a TLS certificate. The `cnf` binding of the full request path is not used here.

## Caller side

The agent that holds the last delegatee key builds the proof like this:

```python
from ada_ledger.binding import create_delegatee_proof
from ada_ledger.delegation import delegation_digest

proof = create_delegatee_proof(
    signer=delegatee_signer,  # kid must equal the last hop delegatee_signing_key kid
    audience=pop_audience,  # defaults to the filter audience
    tenant_id=tenant_id,
    action=tool_call_action(tool, arguments, audience=audience, resource=resource),  # from filter.py
    chain_digests=[delegation_digest(env) for env in chain],
)
```

It puts the result in `params._meta["adae/delegatee_proof"]` next to the chain.

## Reason codes

- `DELEGATION_AND_POP_VERIFIED` allows the call.
- `MISSING_DELEGATION_CHAIN` and `DELEGATION_CHECK_FAILED: <detail>` deny a missing or invalid chain.
- `MISSING_DELEGATEE_PROOF` denies a call with no proof.
- `DELEGATEE_PROOF_INVALID: <detail>` denies a wrong key or request or tenant. It also denies a stale proof.
- `DELEGATEE_PROOF_REPLAYED` denies a proof this process has already accepted.
- `MALFORMED_ARGUMENTS` and `MISSING_TOOL_NAME` deny a malformed call.

Each deny above is written as a signed record. A bad webhook signature is answered 401 and is not recorded.

## Limits

- No revocation check. A revoked delegation still passes until it expires.
- No budgets. No `max_calls` or spend enforcement.
- The replay guard is per process. It lives in memory. It is lost on restart. It is not shared between replicas.
- The proof is not tied to the Obot user identity or to a TLS certificate.
- No transparency log anchoring.
- ADAE is alpha. It has no independent audit.

The full ADAE gateway in `examples/protect_mcp_server` checks revocation and commits the proof nonce and spend in PostgreSQL. This example has not yet been run against a live Obot deployment. The tests call the decision logic directly.

## Run

```sh
pip install agent-delegation-attestation-ledger
python -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b'=').decode())" > record.seed
python examples/obot_webhook_filter/filter.py --config config.json --port 8000
```

`config.json` (`pop_audience` is optional and defaults to `audience`):

```json
{
  "webhook_secret": "same value as the Obot filter secret",
  "trusted_root_keys": { "root-key": { "kty": "OKP", "crv": "Ed25519", "kid": "root-key", "x": "..." } },
  "root_issuer": "org:example",
  "audience": "adae://obot-gateway",
  "resource": "mcp://github",
  "tenant_id": "tenant-example",
  "pop_audience": "adae://obot-gateway",
  "record_signing_seed_file": "record.seed",
  "record_signing_kid": "record-key",
  "record_path": "decisions.jsonl"
}
```

In Obot open **MCP Servers > Filters** and add a custom HTTP webhook filter. Set its URL to `http://<host>:8000/webhook` and its secret to `webhook_secret`. Select the tool calls to check.

## Tests

`tests/test_obot_webhook_filter_example.py` covers these cases.

- A valid two-hop chain with a valid proof is accepted and recorded.
- A missing proof is denied with a signed record.
- A proof signed by the wrong key is denied. This includes the intermediate delegatee key.
- A proof for other arguments or another tenant is denied. A malformed proof is denied.
- A replayed proof is denied.
- A stale proof and a proof from the future are denied.
- A tool outside the delegated scope and a child hop that widens its parent are denied.
- A missing chain is denied. So are malformed arguments and a bad webhook signature.
- A non-tool message passes.
