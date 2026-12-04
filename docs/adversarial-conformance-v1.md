# SPDX-License-Identifier: Apache-2.0

# ADAE open adversarial conformance suite v1

## License boundary

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:ec7779f71a3ccc9b42cdc57422e7bd2445fa0f410d1bef4f4c431ee8762e91f3 -->

This conformance specification and its named runner, test corpus and tests are licensed under Apache-2.0. See [conformance asset licensing](../CONFORMANCE-LICENSES.md) for the named assets and the [repository license](../LICENSE) for ADAE as a whole.

<!-- /coderabbit-ai-generated:v1 -->

## Purpose

ADAE publishes a reproducible, machine-readable adversarial suite for workload and agent identity attestation. The first profile tests SPIFFE JWT-SVID verification against an explicitly supplied test trust bundle. It is designed to be run in CI or against a test-only verifier adapter.

This is a **conformance test suite**, not a certification, security audit, penetration test of an arbitrary production endpoint, or proof that a deployed workload has trustworthy hardware/runtime provenance.

## Included profile

`adae.spiffe-jwt-svid.v1` contains 22 control and adversarial vectors covering:

- Positive controls and exact audience matching.
- Trust-domain isolation and SPIFFE subject syntax.
- Signature verification, key identifier selection, key-use markers, ambiguous keys, and private-key disclosure.
- Missing/invalid claims, expiry, not-before and issued-at handling.
- JOSE algorithm/header restrictions, compact JWS parsing, duplicate JSON members, non-canonical base64url and size limits.

The canonical corpus is `src/adae_conformance/spiffe_jwt_svid_v1.json`. The runner creates a fresh ephemeral RSA key and fresh tokens for each run. It never uses customer identity tokens, production keys, or a live issuer. The ephemeral private key is not passed to the target.

## Run locally

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:b93fa182a374c4a9726ab4d694f05019e70ad731cd9c9109e2084f51900af996 -->

The runner is a standalone package and does not import the ADAE reference verifier.

<!-- /coderabbit-ai-generated:v1 --> From a repository checkout, install only its open runner dependencies and invoke it with your own adapter:

```bash
python -m pip install -r conformance/requirements.txt
PYTHONPATH=src python -m adae_conformance.runner --target my_adapter:build_target --verbose --json-out build/adae-conformance.json --junit-out build/adae-conformance.xml
```

For the ADAE in-process reference verifier, install the full test extra and use the convenience entry point:

```bash
python -m pip install -e ".[test]"
adae-conformance --verbose --json-out build/adae-conformance.json --junit-out build/adae-conformance.xml
```

A third-party verifier implements the target adapter contract and is loaded using:

```bash
adae-conformance --target my_adapter:build_target --verbose
```

The factory must return an object with a synchronous or asynchronous `evaluate(request)` method. The request contains `protocol`, `case_id`, `operation`, and an `input` object with the test JWT-SVID, expected trust domain, audience, and the test-only public JWK bundle. The request intentionally does **not** contain the expected decision. The target returns a mapping with `decision` equal to `accept` or `reject`; any other response is an adapter error. Do not return token contents or sensitive verifier internals.

## Test adapter contract

The adapter runs in an isolated test environment. It must pin the test bundle as a test fixture for the run; it must not treat an arbitrary caller-supplied bundle as a production trust anchor. The bundle is deliberately synthetic and must never be installed in a production trust domain. Test probes must not trigger external tool execution, write operations, cloud API calls, or real-world side effects.

The runner compares the observed decision with the private expected decision held in its local case metadata. Report version 1.2 writes redacted JSON and JUnit with case IDs, categories, severity, expected/actual decisions, adapter error types and per-case elapsed time. JSON also includes latency min/mean/p50/p95/p99/max and the SHA-256 hash of the exact versioned corpus. Reports do not include JWTs, JWKs, claims, signatures, secrets or full exception messages. CLI metadata flags (`--target-label`, `--target-version`, `--region`, `--environment`) identify the tested system and configuration without trusting the adapter to describe itself.

Exit codes: `0` all vectors matched; `1` one or more decisions did not match; `2` adapter/harness error.

## Coverage boundaries

Passing this first profile means only that the target matched these JWT-SVID vectors. It does not establish:

- Authenticity, freshness, federation or secure distribution of production SPIFFE bundles.
- That the runtime extracted the peer identity from the real mTLS connection rather than a request header.
- Proof of possession, secure key custody, hardware/TEE attestation or runtime integrity.
- Cross-layer agent/delegation binding, live revocation freshness, replay prevention, tenant isolation or atomic authorization at the side-effect boundary.
- WIMSE interoperability.

These need separate profiles and integration adapters. The separately versioned `adae.delegation-chain.v1` profile now covers parent-bound multi-hop signatures and static authority attenuation. Separate future profiles are still required for cross-layer binding, live revocation and distributed replay, RFC 8693 actor handling, WIMSE credentials/proof tokens, and evidence binding.

## Standards tracking

Authoritative references: [SPIFFE JWT-SVID specification](https://spiffe.io/docs/latest/spiffe-specs/jwt-svid/), [IETF WIMSE working-group drafts](https://datatracker.ietf.org/group/wimse/documents/), and [OAuth 2.0 Token Exchange (RFC 8693)](https://datatracker.ietf.org/doc/html/rfc8693).


The first profile is based on the stable SPIFFE JWT-SVID specification. WIMSE documents are tracked as versioned Internet-Drafts and are not treated as finalized standards. The WIMSE profile must identify exact draft revisions and carry its own suite/version identifier; draft changes must not silently alter a released test corpus.

## Contribution rules

Every new vector must include a stable ID, attack/control description, expected outcome, severity, requirement reference, and deterministic fixture builder. Include a positive control for each new rejection family. Tests must be isolated, repeatable, side-effect-free and must not require customer credentials or paid cloud resources. A change to expected decisions requires a rationale and an explicit suite-version review.

## Repeatable test and benchmark run

From a checkout with the test extra, Ruff and a **fresh disposable PostgreSQL database** available, set `ADA_TEST_DATABASE_URL` to that database and run:

```bash
PYTHON_BIN=.venv/bin/python ADAE_BENCHMARK_REPETITIONS=3 scripts/run_verification.sh
```

The script runs compile checks, Ruff, the full pytest suite, one warm-up per profile, then three measured runs for each profile. It writes redacted JSON/JUnit and an aggregate JSON report under `build/verification/`. The PostgreSQL integration fixture applies migrations and creates test records: never point `ADA_TEST_DATABASE_URL` at a customer, staging or production database. A fresh empty test database is required for each run because the integration fixture applies the migration chain.

For a third-party implementation, set `ADAE_BENCHMARK_TARGET=module:function`, `ADAE_BENCHMARK_LABEL`, `ADAE_BENCHMARK_VERSION`, `ADAE_BENCHMARK_REGION` and `ADAE_BENCHMARK_ENVIRONMENT` before running. The adapter must be isolated and side-effect-free. Run every candidate on the same corpus hashes, region, resource class, concurrency policy, warm-up and repetition count. This runner measures sequential adapter-call latency; it is not a concurrent throughput benchmark or a full hosted-system capacity test.
