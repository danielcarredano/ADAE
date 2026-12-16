# Obot webhook filter (proof of concept)

This example checks ADAE delegation chains on MCP tool calls that pass through the [Obot](https://github.com/obot-platform/obot) MCP gateway. It uses the Obot [HTTP webhook filter contract](https://docs.obot.ai/functionality/filters/#http-based-filters).

Use it in test environments only. ADAE is alpha. It has no independent audit.

## What it does

1. It verifies the `X-Obot-Signature-256` HMAC when a secret is set.
2. It passes every message that is not `tools/call`.
3. It reads a signed ADAE delegation chain from `params._meta["adae/delegation_chain"]`.
4. It verifies the chain with `ada_ledger.delegation.verify_delegation_chain`. The trusted root keys and root issuer come from config. The required action is `mcp.tools.call:<tool name>`. The audience and resource come from config.
5. It answers 200 to accept or 403 to reject. The body holds a stable reason code and a record ID.
6. It signs every decision as a compact JWS (`typ` `adae-obot-filter-decision+jws`) and appends it to a JSON Lines file. Anyone with the record public key can verify a record later with `ada_ledger.receipts.verify_jws`.

## What it does not do

- Revocation checks
- Nonce or call-count enforcement
- Binding the last delegatee to the Obot caller identity
- Transparency log anchoring

The full ADAE gateway in `examples/protect_mcp_server` does these. This example has not yet been run against a live Obot deployment. The tests call the decision logic and a local HTTP server directly.

## Run

```sh
pip install agent-delegation-attestation-ledger
python -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b'=').decode())" > record.seed
python examples/obot_webhook_filter/filter.py --config config.json --port 8000
```

`config.json`:

```json
{
  "webhook_secret": "same value as the Obot filter secret",
  "trusted_root_keys": { "root-key": { "kty": "OKP", "crv": "Ed25519", "kid": "root-key", "x": "..." } },
  "root_issuer": "org:example",
  "audience": "adae://obot-gateway",
  "resource": "mcp://github",
  "record_signing_seed_file": "record.seed",
  "record_signing_kid": "record-key",
  "record_path": "decisions.jsonl"
}
```

In Obot open **MCP Servers > Filters** and add a custom HTTP webhook filter. Set its URL to `http://<host>:8000/webhook` and its secret to `webhook_secret`. Select the tool calls to check.

## Tests

`tests/test_obot_webhook_filter_example.py` covers a valid two-hop chain, a tool outside the delegated scope, a child hop that widens its parent, a missing chain, a bad webhook signature and a non-tool message.
