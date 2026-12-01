# Open ADAE identity and delegated-authority conformance suites

ADAE publishes two independently versioned adversarial conformance profiles. Each probe is generated with ephemeral signing keys, runs against a side-effect-free adapter, and keeps the expected verdict outside the target request.

## Profile 1: SPIFFE JWT-SVID

- **Suite:** `adae.spiffe-jwt-svid.v1`
- **Corpus:** `src/adae_conformance/spiffe_jwt_svid_v1.json`
- **Coverage:** 22 positive-control and adversarial vectors for JWT-SVID signature, trust domain, audience, key selection, claims, parsing, and subject validation.

## Profile 2: Delegation chain

- **Suite:** `adae.delegation-chain.v1`
- **Corpus:** `src/adae_conformance/delegation_chain_v1.json`
- **Builder:** `src/adae_conformance/delegation_chain_v1.py`
- **Specification:** [delegation-chain profile v1](docs/delegation-chain-conformance-v1.md)
- **Coverage:** 29 positive-control and adversarial vectors for parent-bound Ed25519 chains, signer/key binding, action/resource/audience attenuation, validity windows, hop/call/spend ceilings, currency, cycle prevention, strict schema validation, and configured depth limits.

## Run

Install the test extra:

```bash
python -m pip install -e ".[test]"
```

Run either profile:

```bash
adae-conformance --profile spiffe-jwt-svid --verbose
adae-conformance --profile delegation-chain --verbose
```

The runner also supports redacted JSON and JUnit outputs:

```bash
adae-conformance --profile delegation-chain --json-out build/delegation.json --junit-out build/delegation.xml
```

An external implementation can be evaluated through the adapter contract:

```bash
adae-conformance --profile delegation-chain --target my_adapter:build_target --verbose
```

The adapter receives one isolated probe at a time. It does not receive the expected decision. Probes use ephemeral test keys and a test-only trust bundle; they must never be connected to production issuer trust or real side-effecting tools. The runner intentionally excludes adapter-provided metadata and error text from reports to reduce the risk of probe material being disclosed.

## What passing means — and does not mean

A passing profile means the target matched the published vector set. It is not certification, a production security audit, or proof of runtime/TEE attestation.

The JWT-SVID profile evaluates credential verification. The delegation-chain profile evaluates static cryptographic continuity and authority attenuation. It does **not** establish live revocation freshness, distributed replay resistance, cross-layer transport/application identity binding, action execution enforcement, durable multi-tenant behavior under load, or a deployed production service. Those remain separate test profiles and operational gates.

The current local reference target verifies the two profile families in-process. It is not a customer-hosted service. An external implementation should use its own isolated test tenant and fake side-effecting adapters.

## Licensing

The named conformance assets and their specifications are released under Apache-2.0 as identified in [the conformance license notice](CONFORMANCE-LICENSES.md). Product implementation files outside that scope remain under the repository's proprietary license.

## Independent benchmarking

The separate [competitive benchmark and red-team plan](docs/competitive-benchmark-plan-v1.md) maps ADAE to WIMSE AIMS, OAuth/OpenID, OWASP Agentic Top 10, official MCP protocol conformance, and a fair vendor-adapter benchmark. It distinguishes test results from documentation-only claims and vendors not yet tested.
