# SPDX-License-Identifier: Apache-2.0

# ADAE cross-layer identity binding conformance profile v1

## Status and purpose

This document defines `adae.cross-layer-binding.v1`. It tests the application-level binding function that joins an already-verified workload identity, an authenticated transport-peer identity, a signed application delegation chain, and a trusted server-side relay policy.

The profile is a unit/integration contract around the binding decision. It does **not** authenticate a TLS connection, validate a certificate chain, verify the JWT-SVID signature, or prove that a production adapter extracted the peer identity from a live socket instead of a header. Those upstream trust boundaries must be tested separately using a real mTLS integration environment.

## Profile contents

The canonical vector manifest is `src/adae_conformance/cross_layer_binding_v1.json`; the builder is `src/adae_conformance/cross_layer_binding_v1.py`. The shared CLI runs it using `--profile cross-layer-binding`.

The profile contains 17 vectors:

| Area | Vectors | Coverage |
|---|---:|---|
| Positive control | 1 | Valid workload-peer-to-application-principal binding |
| Workload identity binding | 4 | Subject mismatch, invalid transport SPIFFE ID, expired SVID, wrong transport-service audience |
| Relay authorization | 3 | Missing mapping, unapproved application principal, string instead of principal collection |
| Transport/policy input validation | 4 | Empty connection ID, non-mapping policy, invalid principal value, invalid peer |
| Application delegation binding | 5 | Wrong root issuer, wrong application audience, wrong action, wrong resource, tampered delegation signature |

Every vector uses fresh ephemeral Ed25519 delegation-signing keys and a synthetic SVID fixture. The expected decision is held by the runner and is not sent to the target.

## Required verifier behavior

A conforming target must:

1. Require a typed result from its trusted upstream JWT-SVID verifier. Never promote caller-supplied claims or a raw JSON object to verified identity evidence.
2. Obtain the transport-peer SPIFFE ID and connection identifier from the authenticated transport adapter, not an untrusted request header.
3. Require the verified SVID subject to match the authenticated transport peer exactly.
4. Require the SVID to be unexpired and to contain the configured transport-service audience.
5. Require a trusted server-side relay-policy entry for that transport peer.
6. Require the terminal application principal in the signed delegation chain to be explicitly allowed by that relay policy.
7. Verify the delegation chain against the configured root authority and exact application audience/action/resource.
8. Reject malformed policy values and missing transport binding fields.

The reference adapter reconstructs a typed SVID object from the profile's synthetic fixture to exercise the binding function. This is only a harness fixture and is **not** an upstream signature verification step. External adapters must integrate their real verified-SVID result and live transport peer source.

## Run

```bash
python -m pip install -e ".[test]"
adae-conformance --profile cross-layer-binding --verbose
```

External adapters can use the shared contract:

```bash
adae-conformance --profile cross-layer-binding --target my_adapter:build_target --verbose
```

The adapter receives one isolated `verify_cross_layer_binding` probe at a time. The request includes a synthetic verified-SVID fixture, transport-peer fixture, signed delegation chain, public test root key, and relay policy. It does not receive the expected decision or private signing keys. All probes are test-only and side-effect-free.

## Coverage limits

Passing this profile means only that the target matched the 17 application-level binding vectors. It does not prove:

- A live TLS session was established with the expected certificate and peer SPIFFE ID.
- The peer identity was sourced from the authenticated TLS connection rather than an HTTP header or proxy-supplied value.
- The SVID signature was verified against an authenticated SPIFFE bundle or that key rotation/federation is secure.
- The transport connection ID is non-replayable or bound to a specific live channel by the transport implementation.
- The relay policy is stored, versioned, approved, and retrieved securely in production.
- Revocation is current at the binding or execution instant.
- The tool execution boundary is race-free or side effects are idempotent.
- Runtime/TEE attestation or hardware-backed key custody exists.

Those require a real mTLS/SPIRE adapter, authenticated trust-bundle lifecycle, durable server-side policy integration, revocation and execution race testing, and external assessment. Passing this profile is not certification or production security approval.

## Licensing

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:8e58a696891d5496f24a43e0882e20e9b9af35454b398276f2f10974bb69e4c6 -->

See [conformance asset licensing](../CONFORMANCE-LICENSES.md) for the named assets and the [repository license](../LICENSE) for ADAE as a whole.

<!-- /coderabbit-ai-generated:v1 -->
