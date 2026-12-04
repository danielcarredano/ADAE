<!-- coderabbit-ai-generated:v1 -->

# Web Bot Auth interoperability

ADAE provides a separate [Ed25519 Web Bot Auth helper](../src/ada_ledger/web_bot_auth.py) for the request signature profile in [draft-ietf-webbotauth-httpsig-protocol-01](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html). The draft is an interoperability target, not a final standard or a claim of full conformance.

- `sign_web_bot_request` signs a prepared HTTPS request's method, target URI and dictionary `Signature-Agent` member. It uses the public key's JWK thumbprint as the key ID and a two minute signature lifetime.
- `verify_web_bot_request` verifies one Ed25519 Web Bot Auth signature with public JWKs explicitly configured for the expected directory URL. It checks that the matching signature covers that URL and the authority or target URI. Legacy string headers require explicit opt-in. The helper makes no network requests and performs no automatic key rotation or discovery.
- The returned identity indicates proof of possession for the configured directory key. It does not verify the request body, prevent replay or authorize ADAE actions. The existing [ADAE action profile](protocol-profile-adae-021-v1.md) still requires its own signature, body digest, nonce, and ledger checks.

## Verification

```bash
python -m pytest -q tests/test_web_bot_auth.py tests/test_http_signatures.py
```

For the external check, ADAE verified the two [Cloudflare draft vectors](https://github.com/cloudflare/web-bot-auth/blob/bbef2a82fe41da0c44a6223eb090506857aaeaec/examples/verification-workers/test/draft-ietf-webbotauth-httpsig-protocol-01.json) with a test clock inside their validity window, using the Ed25519 public key from Cloudflare's example directory. A fresh GET signed by ADAE with Cloudflare's published test fixture key was accepted by the [public debug verifier](https://http-message-signatures-example.research.cloudflare.com/debug), which returned HTTP 200 and `status: valid`. These checks use only public test fixtures; configure distinct keys for real deployments.
