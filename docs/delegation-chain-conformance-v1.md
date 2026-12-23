# SPDX-License-Identifier: Apache-2.0

# ADAE delegated-authority chain conformance profile v1

## Status and purpose

This document defines the public test profile `adae.delegation-chain.v1`. It evaluates cryptographic continuity and static authority attenuation for the ADAE `adae-delegation/1` envelope. It is designed for isolated, side-effect-free test adapters and CI.

This profile is not a certification, penetration test, or proof that a running service correctly enforces revocation, tenant isolation, tool execution, or production identity lifecycle.

## Profile contents

The canonical vector manifest is `src/adae_conformance/delegation_chain_v1.json`; the deterministic probe builder is `src/adae_conformance/delegation_chain_v1.py`. The shared runner accepts `--profile delegation-chain`.

The 31 vectors are grouped as follows:

| Area | Vectors | What is checked |
|---|---:|---|
| Controls | 2 | Valid root envelope and valid three-hop attenuated chain. Both expect accept. The target must charge their call and spend ceilings. A stateless target cannot and must reject them. |
| Root trust and signer continuity | 5 | Forged signature, untrusted root key, root issuer substitution, incorrect child signer, parent-digest substitution |
| Envelope integrity/schema | 6 | Payload tampering, unsupported version, unknown fields, private JWK material, duplicate actions, duplicate JSON member |
| Authority attenuation | 10 | Action, resource, audience, validity start/end, hop, call, spend and currency limits, forbidden redelegation |
| Request binding | 3 | Requested audience, action and resource must be covered |
| Graph and time validity | 4 | Duplicate ID, principal cycle, expired and not-yet-valid delegation |
| Resource limits | 1 | Configured maximum chain depth |

The vector set includes all the above categories; a specific count should be derived from the manifest rather than inferred from the category labels if vectors are reorganized in a later suite revision.

Each probe uses freshly generated Ed25519 keys. The target receives only the public root key, signed envelopes and the request context. It does not receive the expected outcome or private signing keys. The runner records fixed outcome fields and ignores adapter-provided messages/metadata.

## Required verifier behavior

A conforming target must:

1. Accept only the exact supported envelope version and field set.
2. Verify the root signature against a trust anchor supplied out-of-band by the adapter's test fixture.
3. Bind every child to the digest of the complete signed parent envelope.
4. Require the child signer to match the public key explicitly delegated by the immediate parent.
5. Ensure every child narrows, never widens, audiences, actions, resources, validity, hop depth, call count, spend ceiling and currency.
6. Reject repeated delegation identifiers, principal cycles, self-delegation and chains exceeding the configured depth.
7. Verify that the complete chain covers the requested audience, action and resource at the supplied evaluation time.
8. Parse `chain_json` strictly when a probe sends it instead of `chain`, and reject a duplicate member.
9. Charge the call and spend ceilings of every hop for the request before it accepts. A target that cannot charge them must reject or return unproved with unenforceable_constraint. A stateless target is in this position.

The profile's fixture builder is intentionally separate from the target. A target adapter must not use an expected decision embedded in the request; no such field is provided.

## Run

Install the test extra and invoke:

```bash
python -m pip install -e ".[test]"
adae-conformance --profile delegation-chain --verbose
```

External implementations can be loaded through the runner's adapter contract:

```bash
adae-conformance --profile delegation-chain --target my_adapter:build_target --verbose
```

The adapter factory must return an object with `evaluate(request)`, synchronous or asynchronous, that returns `{"decision": "accept"}` or `{"decision": "reject"}`. Any other shape is a harness error. The adapter must be isolated from real customers, production trust roots, cloud credentials and side-effecting tools.

Exit codes are 0 when all vectors match, 1 for one or more decision mismatches, and 2 for harness/adapter errors.

## Per-check outcomes (draft)

A draft maps each vector to a named check and outcome. See [delegation chain per-check outcomes](delegation-chain-check-outcomes.md). It records why a stateless target must reject DEL-001 and DEL-002.

The corpus has 2 accept vectors and 29 reject vectors. A target that rejects every vector fails DEL-001 and DEL-002. A test in `tests/test_delegation_conformance.py` checks this.

The reference target in `src/ada_ledger/conformance_reference.py` enforces the ceilings with a fresh in-memory ledger per vector. It charges one call at every hop. It accepts only when every hop has room. A stateless verifier has no ledger. It must pass `stateless=True` to `verify_delegation_chain` and reject with unenforceable_constraint. It must not accept a chain whose ceilings it cannot enforce.

## Coverage limits

Passing this profile establishes only that the target matched these 31 static delegation-chain vectors. It does not validate:

- Fresh or authentic distribution of production root trust anchors.
- Live revocation checks, revocation epoch freshness or race-free revocation propagation.
- Distributed nonce/replay handling, duplicate execution suppression or idempotent recovery.
- Binding of application principals to authenticated mTLS peers or cloud workload identity.
- Authorization-to-execution time-of-check/time-of-use behavior at a real side-effect boundary.
- Tenant isolation in a deployed database under concurrency.
- Runtime integrity, proof of possession, X.509-SVID, WIMSE WPT or hardware/TEE attestation.
- MCP protocol interoperability or customer production readiness.

These claims require separate integration profiles and independent validation. In particular, static cryptographic chain validation must never be treated as permission to execute an action; live policy, revocation and transactional action reservation remain mandatory.

## Licensing

See [conformance asset licensing](../CONFORMANCE-LICENSES.md) for the named assets and the [repository license](../LICENSE) for ADAE as a whole.

