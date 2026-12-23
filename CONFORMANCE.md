# Open ADAE identity and delegated-authority conformance suites

ADAE publishes seven stable, independently versioned adversarial conformance profiles. Profiles 1 to 5 are described first. The revocation-request and revocation-epoch-chain profiles are described further down. The experimental argument-constraint profile is separate and is not counted. Each probe is generated with ephemeral signing keys, runs against a side-effect-free adapter, and keeps the expected verdict outside the target request.

## Profile 1: SPIFFE JWT-SVID

- **Suite:** `adae.spiffe-jwt-svid.v1`
- **Corpus:** `src/adae_conformance/spiffe_jwt_svid_v1.json`
- **Coverage:** 22 positive-control and adversarial vectors for JWT-SVID signature, trust domain, audience, key selection, claims, parsing, and subject validation.

## Profile 2: Delegation chain

- **Suite:** `adae.delegation-chain.v1`
- **Corpus:** `src/adae_conformance/delegation_chain_v1.json`
- **Builder:** `src/adae_conformance/delegation_chain_v1.py`
- **Specification:** [delegation-chain profile v1](docs/delegation-chain-conformance-v1.md)
- **Coverage:** 31 vectors (2 accept controls and 29 adversarial rejects) for parent-bound Ed25519 chains, signer/key binding, action/resource/audience attenuation, validity windows, hop/call/spend ceilings, currency, cycle prevention, strict schema validation, duplicate JSON members, forbidden redelegation, ceiling enforcement through a ledger (the reference target uses an in-memory ledger per vector and a stateless verifier must reject), and configured depth limits.

## Profile 3: Cross-layer identity binding

- **Suite:** `adae.cross-layer-binding.v1`
- **Corpus:** `src/adae_conformance/cross_layer_binding_v1.json`
- **Builder:** `src/adae_conformance/cross_layer_binding_v1.py`
- **Specification:** [cross-layer binding profile v1](docs/cross-layer-binding-conformance-v1.md)
- **Coverage:** 17 vectors for SVID/transport peer agreement, audience and expiry, relay-policy enforcement, delegation scope binding and malformed input rejection. The profile uses a synthetic pre-verified SVID fixture; it does not authenticate real TLS or verify JWT signatures.

## Profile 4: Revocation acknowledgement and freshness

- **Suite:** `adae.revocation-freshness.v1`
- **Corpus:** `src/adae_conformance/revocation_freshness_v1.json`
- **Builder:** `src/adae_conformance/revocation_freshness_v1.py`
- **Specification:** [revocation freshness profile v1](docs/revocation-freshness-conformance-v1.md)
- **Coverage:** 35 vectors for Ed25519 consumer acknowledgement JWS, exact tenant/consumer/event/epoch binding, trust key and timestamp validation, and database-derived revocation freshness/watermark invariants.

## Profile 5: Signed revocation event

- **Suite:** `adae.revocation-event.v1`
- **Corpus:** `src/adae_conformance/revocation_event_v1.json`
- **Builder:** `src/adae_conformance/revocation_event_v1.py`
- **Specification:** [signed revocation-event profile v1](docs/revocation-event-conformance-v1.md)
- **Coverage:** 33 vectors for Ed25519 event JWS signatures, authority/tenant/subject/reason/time binding, strict JWS encoding and compatibility controls.

## Run

Install the test extra for the five ADAE-owned security profiles:

```bash
python -m pip install -e ".[test]"
```

Run the profiles:

```bash
adae-conformance --profile spiffe-jwt-svid --verbose
adae-conformance --profile delegation-chain --verbose
adae-conformance --profile cross-layer-binding --verbose
adae-conformance --profile revocation-freshness --verbose
adae-conformance --profile revocation-event --verbose
```

The runner also supports redacted JSON and JUnit outputs (report schema v1.2). Each result records per-probe elapsed time; the JSON report includes p50/p95/p99 latency and the SHA-256 of the exact profile corpus. Use `--target-label`, `--target-version`, `--region` and `--environment` to identify a system under test for fair comparisons.

```bash
adae-conformance --profile delegation-chain --json-out build/delegation.json --junit-out build/delegation.xml
```

An external implementation can be evaluated through the adapter contract:

```bash
adae-conformance --profile delegation-chain --target my_adapter:build_target \
  --target-label "Candidate A" --target-version "2026.12" \
  --region "us-west-2" --environment "4-vCPU-16-GiB" --verbose
```

The adapter receives one isolated probe at a time. It does not receive the expected decision. Probes use ephemeral test keys and a test-only trust bundle; they must never be connected to production issuer trust or real side-effecting tools. The runner intentionally excludes adapter-provided metadata and error text from reports to reduce the risk of probe material being disclosed.

## Official MCP protocol conformance

CI additionally runs the official upstream `@modelcontextprotocol/conformance@0.1.11` server runner against ADAE's real MCP server implementation, using only the supported scenarios below:

- `server-initialize`: **1/1 passed**
- `tools-list`: **1/1 passed**

The test host is `tests/mcp_conformance_host.py`, bound only to `127.0.0.1`. It uses a synthetic, short-lived test bearer token injected inside the loopback ASGI wrapper. Its backend raises if authorization or revocation state is invoked; no customer identity, production secret, or side-effecting tool is used. CI commands:

```bash
npx --yes @modelcontextprotocol/conformance@0.1.11 server --url http://127.0.0.1:3001/mcp --scenario server-initialize --verbose
npx --yes @modelcontextprotocol/conformance@0.1.11 server --url http://127.0.0.1:3001/mcp --scenario tools-list --verbose
```

This is a scoped external protocol check, not a full MCP server-suite pass or certification. It does not currently test tool invocation, resources, prompts, OAuth authorization-server flows, live authentication, or ADAE's identity/revocation security claims. Those require separate scenarios and integration fixtures. The conformance framework and its supported scenarios are maintained at [the official MCP conformance repository](https://github.com/modelcontextprotocol/conformance).

## What passing means — and does not mean

A passing profile means the target matched the published vector set. It is not certification, a production security audit, or proof of runtime/TEE attestation.

The JWT-SVID profile evaluates credential verification. The delegation-chain profile evaluates static cryptographic continuity and authority attenuation. The cross-layer profile checks the application binding function against a synthetic pre-verified SVID fixture, not a real TLS connection or upstream signature-verification boundary. The revocation-event profile checks signed event authority/claim/time verification; the revocation-freshness profile checks consumer acknowledgement JWS and synthetic database-watermark freshness. Neither profile proves event delivery, multi-consumer acknowledgement order, distributed replay resistance or multi-instance linearizability. The official MCP scenarios validate only initialization and tool discovery. None of these tests establishes execution-boundary safety under real workload, durable multi-tenant behavior under load, or a deployed production service. Those remain separate test profiles and operational gates.

The current local reference target verifies all five ADAE profile families in-process. It is not a customer-hosted service. An external implementation should use its own isolated test tenant and fake side-effecting adapters.

## Licensing

See [conformance asset licensing](CONFORMANCE-LICENSES.md) for the named assets and the [repository license](LICENSE) for ADAE as a whole.

## Repeatable verification and independent benchmarking

For a full local run, including PostgreSQL integration tests and three warmed repetitions of all seven stable profiles, use `scripts/run_verification.sh` with `ADA_TEST_DATABASE_URL` pointing to a **fresh disposable PostgreSQL database**. The fixture applies migrations, so never use a customer or production database. Outputs are written under `build/verification/`; `scripts/summarize_conformance_benchmarks.py` aggregates the redacted per-run reports.

The separate [competitive benchmark and red-team plan](docs/competitive-benchmark-plan-v1.md) maps ADAE to WIMSE AIMS, OAuth/OpenID, OWASP Agentic Top 10, official MCP protocol conformance, and fair vendor adapters. The current latency numbers are measurements of ADAE's in-process reference target only. No AWS, Google, Microsoft, Aembit or other commercial platform has yet been tested head-to-head, and no superiority claim is supported by these results.

## Scoped revocation request profile

Run `adae-conformance --profile revocation-request` for the 22-case tenant/delegation revoker authorization suite. The same signed inputs are tested by the separately written Go verifier in `interop/go/testdata/revocation_request_v1.json`. See [`docs/revocation-request-conformance-v1.md`](docs/revocation-request-conformance-v1.md).

## Durable revocation epoch-chain profile

Run `adae-conformance --profile revocation-epoch-chain` for the 16-case epoch/event history suite. The separately written Go verifier consumes the same one-snapshot row inputs in `interop/go/testdata/revocation_epoch_chain_v1.json`. See [`docs/revocation-epoch-chain-conformance-v1.md`](docs/revocation-epoch-chain-conformance-v1.md).

## Experimental signed argument-constraint profile

The additive adae-argument-constraints/1 profile has a separate offline vector corpus and runner. It is not folded into the stable 0.21 suite manifest because it is an experimental companion profile pending independent review. The corpus includes a signed two-hop delegation/sidecar chain and permit/deny cases for numeric bounds, exact values, closed-world argument names and required fields.

~~~bash
python tools/argument_constraints/run.py
python tools/argument_constraints/run.py --json
~~~

See [the profile specification](docs/protocol-profile-adae-argument-constraints-v1.md), [JSON Schema](schemas/adae-argument-constraints-v1.schema.json), and [vector runner notes](tools/argument_constraints/README.md). A passing run means the implementation matched the expected permit/deny outcomes for the published vectors only; it does not establish conformance to every part of this experimental profile, AAT conformance, IETF standardization, certification, or deployment security validation.
