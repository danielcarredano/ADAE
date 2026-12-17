# Caller binding for delegation chains (`adae-caller-binding/1`)

| | |
|---|---|
| **Status** | Alpha. Experimental and optional. No independent audit. |
| **Reference implementation** | `src/ada_ledger/caller_binding.py` (`issue_caller_challenge`, `create_caller_binding_proof`, `verify_caller_binding`, `InMemoryNonceReplayGuard`) |
| **Builds on** | [`adae-delegation/1`](protocol-profile-adae-delegation-v1.md) |
| **License** | Apache-2.0 |

## Why

`verify_delegation_chain` proves that authority flowed from a trusted root to a final delegatee. A chain is not a secret. Anyone who sees a chain can present it. This profile adds an optional check that the presenter holds the private key the last hop delegated to (`delegatee_signing_key`). It is one way to meet the proof-of-possession part of [delegation profile §7 item 1](protocol-profile-adae-delegation-v1.md#7-relying-party-obligations-beyond-chain-verification).

The request path already has a heavier proof, `adae-delegatee-pop/1` in `ada_ledger.binding`, that covers an exact request digest and a tenant. This profile is lighter. It only needs a chain and a verifier-issued challenge. Use it where the full request path is not in play.

## Flow

1. The verifier calls `issue_caller_challenge(audience=..., action=..., ttl_seconds=60)`. It stores the returned `nonce` and sends the challenge to the caller.
2. The caller calls `create_caller_binding_proof(challenge, chain=chain, private_key=final_delegatee_key)`. The key can be an `Ed25519PrivateKey` or any `Ed25519Signer`.
3. The verifier calls `verify_caller_binding(chain, proof, expected_nonce=..., audience=..., action=..., trusted_root_keys=..., expected_root_issuer=..., required_resource=..., now=..., replay_guard=...)`.

```python
challenge = issue_caller_challenge(audience="payments-api", action="payment:read")
proof = create_caller_binding_proof(challenge, chain=chain, private_key=agent_key)
result = verify_caller_binding(
    chain, proof,
    expected_nonce=challenge["nonce"], audience="payments-api", action="payment:read",
    trusted_root_keys={"root-key": root_jwk}, expected_root_issuer="org:acme",
    required_resource="account:123", replay_guard=guard,
)
```

## Proof format

A proof uses the same envelope shape as a delegation. It is an object with exactly `payload` and `signature`. The signature is the unpadded base64url Ed25519 signature over the RFC 8785 JCS bytes of `payload`.

| Member | Meaning |
|---|---|
| `profile` | Always `adae-caller-binding/1`. |
| `nonce` | The verifier's challenge nonce. 22 to 128 base64url characters. |
| `aud` | The verifier audience. |
| `action` | The action or tool being invoked. |
| `iat`, `exp` | Issue and expiry times in Unix seconds. The lifetime is at most 300 seconds. |
| `chain_digest` | `delegation_digest` of the final envelope. It ties the proof to one chain. |
| `delegatee` | The final delegatee principal. |
| `delegatee_key_id` | The `kid` of the final `delegatee_signing_key`. |

Unknown or missing members are rejected.

## What the verifier checks

`verify_caller_binding` always verifies the chain itself with `verify_delegation_chain`. It uses `audience` as the expected audience and `action` as the required action. A tampered or unverified chain fails with `caller_binding.chain_invalid`. Then it checks these in order.

1. The proof commits to the final envelope digest, the final delegatee and its key id.
2. The signature verifies under the final `delegatee_signing_key`.
3. The nonce equals `expected_nonce`.
4. The audience and the action match.
5. The lifetime is positive and within `max_lifetime_seconds`. The proof is inside `iat` and `exp` with `max_clock_skew_seconds` of skew. The default skew is 30 seconds.
6. If a `replay_guard` is given the nonce is consumed last. A failed proof does not burn the nonce.

Failures raise `CallerBindingError`. Its `code` is one of `caller_binding.malformed_proof`, `chain_invalid`, `chain_mismatch`, `key_mismatch`, `signature_invalid`, `nonce_mismatch`, `audience_mismatch`, `action_mismatch`, `lifetime_too_long`, `not_yet_valid`, `expired` or `replayed`. Each has the `caller_binding.` prefix. Bad verifier settings raise a plain `ValueError`. Success returns `VerifiedCallerBinding`.

## Replay

`InMemoryNonceReplayGuard` is a small helper for tests and single-process use. It is thread safe. It forgets everything on restart. It is not shared between processes or hosts. When full it fails closed. A deployment with more than one verifier instance needs a shared store with an atomic insert-if-absent, such as a database unique constraint on the nonce. Any object with `consume(nonce, *, expires_at, now) -> bool` can be passed.

## What this proves

- The presenter held the final delegatee private key when it signed the challenge.
- The proof was made for this verifier audience, this action, this nonce and this exact chain.
- The proof is fresh within its short window.

## What this does not prove

- It does not check revocation. Revocation remains a separate required step.
- It does not enforce budgets, call ceilings or live policy.
- It does not bind the transport. Combine it with mTLS or a workload identity if the channel matters.
- It does not cover the request body or arguments. Use `adae-delegatee-pop/1` or RFC 9421 signatures for that.
- It does not stop a party that has stolen the final delegatee key.
- The in-memory replay guard does not stop replay across processes.

This code is alpha. It has had no independent audit. It is not part of the published conformance suites yet.
