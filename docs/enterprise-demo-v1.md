# ADAE Enterprise Demonstration v1

## What the demonstration proves

The local demo creates three accepted, parameter-bound action receipts for one demo agent. Two can be executed once: a payment-style action and a `sim://` cloud-resource update. An administrator then revokes the shared delegation. The third receipt was authorized before that revocation, but its execution attempt is blocked at the gateway before a claim or downstream adapter invocation.

The dashboard's four-step drill is:

1. Run the payment reference action.
2. Run the cloud reference operation.
3. Revoke the agent delegation.
4. Attempt the next protected payment operation and observe the denial.

Expected outcome: one synthetic payment, one local cloud-resource update, one committed revocation, and one blocked attempt. No production payment or cloud system is contacted.

## Evidence

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:cd043dfb9899bad071ca5a8c5a3f8ccfa5d9170f8ab43da24129bd54944b773d -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:3626918e490bdadf224356f4d49d3db59cc916ef88e33d96cdbb4fe8b49ebdcf -->

Use **Check evidence consistency** in the UI, or download the JSON and run `adae-verify-evidence --consistency-only bundle.json`. The independent verifier checks the receipt/action digest, parameters digest, verification evidence digest, hash-linked execution events, revocation event chain, and whole-bundle digest. The bundle contains the blocked operation's JTI and digest, the denial reason, and `downstream_invoked: false`.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

## Run locally

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:34b0c677c456d86f9c1b596473b29b4e0c5993dd7d3254d22d654bacd7503cf5 -->

```bash
pip install -e '.[mcp]'
python -m ada_ledger.demo --host 127.0.0.1 --port 8765
```

<!-- /coderabbit-ai-generated:v1 -->

Then visit `http://127.0.0.1:8765`. Use **Reset demonstration** to restore the initial state. State is in-memory and resets when the process restarts.

## Limits

This is an executable reference demonstration of gateway and evidence behavior. The production authorization backend, PostgreSQL migration and MCP tool registration are part of the codebase, but the dashboard deliberately uses a local fixture ledger so that it is safe to run without cloud credentials or a production database. The demo fixture's workload identity is not proof of real-world SPIFFE possession; production hosts must supply a `VerifiedSpiffeJwtSvid` obtained from `verify_jwt_svid` using their trusted bundle.
