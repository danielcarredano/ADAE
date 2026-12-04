<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:ed5f350df276453b923dc57d0225c3a80820c95c23141c16f98ab3047e8f03d0 -->

# AuthZEN receipt-bound evaluation

[AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html) defines an evaluation request and a Boolean decision. ADAE's [authorization contract](enterprise-authorization-engine-v1.md) requires a committed receipt for an allow, while its [execution gateway](execution-enforcement-v1.md) claims that receipt once and checks revocation immediately before side effects.

## Deployment boundary

`ada_ledger.authzen_http.create_authzen_app` builds a standalone ASGI application with `POST /access/v1/evaluation`. Mount it only for a trusted PEP that **always sends the protected action through the same ADAE execution gateway**. <!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:73cc451daad20eb9f374dd7ad8eb127ed772f34e22a111ee34e6cfe4ae59bbdb -->

Install the `host` extra for Starlette. The host must authenticate the PEP and return an `AuthzenCaller` with a verified, tenant-bound `McpPrincipal` and any verified transport identity required by the gateway. Configure TLS, mTLS or another PEP authentication mechanism in the deployment. Set the optional `auth_challenge` to the applicable scheme when authentication uses a challenge.

<!-- /coderabbit-ai-generated:v1 -->

The response is a point-in-time check of a committed receipt. Evaluation does not claim the receipt or perform an action. A positive response can be followed by revocation or a concurrent claim, so it must not be treated as a durable execution grant. The PEP must submit the same receipt to `ExecutionGateway.execute` and honor that result before any side effect. An ordinary PEP that acts directly on `decision: true` is not compatible with this endpoint.

The endpoint does not create the receipt. First obtain one through ADAE's existing authorization path, which verifies the delegation, consumes the nonce and atomically reserves the budget. The PEP then presents its reference:

```json
{
  "subject": {"type": "adae-principal", "id": "agent:example"},
  "resource": {"type": "adae-resource", "id": "account:123"},
  "action": {
    "name": "payment:create",
    "properties": {
      "audience": "payments-api",
      "amount_minor": 100,
      "currency": "USD",
      "parameters": {}
    }
  },
  "context": {
    "adae": {
      "action_jti": "receipt-action-jti",
      "action_digest": "64-lowercase-hex-character-action-digest"
    }
  }
}
```

The action properties must match the receipt exactly. Extra subject or resource properties, mismatched identities or fields, missing execution scope, or absent/invalid receipt references deny access. The host authenticator supplies the tenant and OAuth client, not request JSON. The endpoint reuses the gateway's receipt context verification and performs the database claim checks inside a transaction forced to roll back. Database or authentication errors fail closed.

The rollback preview does not call the distributed replay coordinator or perform the final claim. Those checks belong to the execution gateway and remain mandatory. Existing action acceptance, nonce and budget behavior are unchanged.

## Validation and limits

```bash
python -m pytest -q tests/test_authzen.py tests/test_authzen_http.py
```

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:c1706f2f66cb64711d7e937ed173aba261142a3b922c5712ecc835a029f50428 -->

The PostgreSQL integration tests verify that repeated previews leave no claim or event. The trusted PEP test runs over loopback HTTPS with a temporary certificate and test token. It uses the real gateway with an in-memory action adapter: one committed receipt executes once, and a second receipt revoked after evaluation cannot execute.

With the repository's migrated PostgreSQL 17 fixture and OpenSSL available, run:

```bash
pytest -q tests/test_request_path_postgres.py -k 'trusted_pep or execution_preview'
```

<!-- /coderabbit-ai-generated:v1 -->

The [OpenID Foundation suite](https://openid.net/certification/authzen_testing/) has not been run. It needs a reachable HTTPS PDP, an account, and its certification fixture. This receipt-bound profile additionally requires valid ADAE receipts and a trusted PEP, so the official fixture must be adapted before its positive decisions can be tested. No certification or full AuthZEN conformance is claimed.


<!-- /coderabbit-ai-generated:v1 -->