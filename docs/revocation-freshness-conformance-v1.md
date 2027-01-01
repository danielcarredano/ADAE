# SPDX-License-Identifier: Apache-2.0

# ADAE revocation acknowledgement and freshness conformance profile v1

## Status and purpose

This document defines `adae.revocation-freshness.v1`. It evaluates two local verifier boundaries used by ADAE's revocation path:

1. An Ed25519 signed consumer acknowledgement JWS, bound to an exact tenant, consumer, event digest and consumer epoch.
2. A database-derived consumer watermark, checked for completeness, history integrity, freshness age, and clock validity.

This profile uses ephemeral test keys and synthetic database-status records. It does not deliver events over a network, authenticate remote consumers, test multiple concurrent workers, or prove distributed replay protection.

## Profile contents

- **Suite:** `adae.revocation-freshness.v1`
- **Corpus:** `src/adae_conformance/revocation_freshness_v1.json`
- **Builder:** `src/adae_conformance/revocation_freshness_v1.py`
- **Tests:** `tests/test_revocation_freshness_conformance.py`
- **CI command:** `adae-conformance --profile revocation-freshness --verbose`

The profile contains 38 vectors:

| Area | Vectors | Coverage |
|---|---:|---|
| Signed acknowledgement | 22 | Valid positive control; EdDSA signature and trusted key; header and payload profile; exact tenant, consumer, event digest and epoch; freshness and clock skew; JTI, schema and compact-JWS validation |
| Revocation watermark | 16 | Fresh non-empty and empty controls; lagging/ahead consumer; broken history; negative epochs; empty/malformed head digest; stale/future database check; age boundary at max minus one, max and max plus one; timezone validation |

Every acknowledgement probe generates a new Ed25519 private key and passes only its public JWK to the verifier. Expected decisions are held by the harness and are not sent to the target.

## Required verifier behavior

A conforming target must:

1. Accept only the exact compact JWS acknowledgement profile and EdDSA algorithm.
2. Resolve the protected key ID against a trusted consumer-key set and verify the signature.
3. Bind the claims to the expected tenant ID, consumer ID, event digest and exact event epoch.
4. Reject missing/unknown header or payload fields, malformed compact serialization, invalid signature size, and incompatible key metadata.
5. Enforce acknowledgement issuance age and configured clock skew.
6. Treat freshness as a trusted database-derived status, not caller-supplied authorization evidence.
7. Reject incomplete, corrupt, inconsistent, lagging, ahead-of-head, stale or future-dated revocation status. Freshness is the half-open interval `0 <= age < max`. A status-cache age equal to the maximum is stale. This aligns with section 3.5 of the individual Internet-Draft draft-ezell-wimse-delegation-interop-profile-01, which is not adopted by a working group.
8. Require the acknowledged consumer epoch to equal the current durable head before treating the consumer state as fresh.

The reference adapter calls ADAE's `verify_revocation_ack_jws` and `RevocationFreshnessStatus.assert_fresh` implementations with fixed test policy settings: 300 seconds maximum acknowledgement age, 30 seconds clock skew, and 5 seconds maximum status-cache age.

## Run

```bash
python -m pip install -e ".[test]"
adae-conformance --profile revocation-freshness --verbose
```

For redacted machine-readable reports:

```bash
adae-conformance --profile revocation-freshness --json-out build/revocation.json --junit-out build/revocation.xml
```

An independent implementation can use the same adapter contract:

```bash
adae-conformance --profile revocation-freshness --target my_adapter:build_target --verbose
```

The adapter receives one isolated acknowledgement or watermark probe at a time and does not receive the expected verdict. Use only isolated test keys, synthetic tenants, synthetic consumers and fake status records.

## Separately written Go implementation

The experimental, separately written Go implementation also verifies this same 38-case corpus through `interop/go/testdata/revocation_freshness_v1.json`. Run `go test -run '^TestPublishedRevocationFreshnessConformance$' -count=1 -v ./...` from `interop/go`, or submit a single expectation-free profile request to `go run ./cmd/adae-verify --profile revocation-freshness -input probe.json`. The Go verifier uses the standard Ed25519 implementation and does not import or call the Python reference implementation. The 2026-12-02 run passed 35/35 cases; the commit-bound Go test, race, fuzz and CLI evidence is in [`go-revocation-freshness-v1.json`](../docs/benchmark-evidence/2026-12-02/go-revocation-freshness-v1.json). This is a second implementation of the **local acknowledgement and watermark verification profile only**, not of the distributed delivery or cascading-revocation service.

## Coverage limits

Passing the 38-vector profile means only that the target matched the published signature and status vectors. It does not prove:

- That a consumer applied the revoked subject before acknowledging it.
- That a production consumer key or identity is authentic, active, correctly rotated or hardware-protected.
- That the event reached every consumer or that acknowledgements propagate in order across separate processes.
- That duplicate, delayed, reordered or replayed network deliveries are rejected across concurrent workers or instances.
- That lease claims, retries, dead-letter handling, restarts and acknowledgements remain race-free under database contention.
- That PostgreSQL status reads and action execution are linearizable under real concurrent load; the durable database transaction and execution-claim gates need separate integration tests.
- That a live revocation race cannot pass between the status read and an external side effect.

Those claims require a multi-process test harness with isolated PostgreSQL, independently running consumer workers, fault injection, restart and clock-skew tests, plus side-effect counters around the execution boundary. This profile is not a distributed revocation certification or production security assessment.

## Licensing

See [conformance asset licensing](../CONFORMANCE-LICENSES.md) for the named assets and the [repository license](../LICENSE) for ADAE as a whole.


### Cache age compatibility

A timestamp ahead of the verifier by at most the configured skew has effective
age zero. Larger future offsets fail validation. A zero maximum permits no cached
status, including one with effective age zero. Go callers using a zero-valued
`MaxCacheAgeSeconds` must now pass an explicit positive value to enable reuse.
The profile adapter supplies five seconds. This boundary concerns status reads,
not the separate lifetime of a signed acknowledgement.
