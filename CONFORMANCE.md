# Open ADAE identity-attestation conformance suite

ADAE now publishes a versioned adversarial conformance suite for SPIFFE JWT-SVID verification.

- **Suite:** `adae.spiffe-jwt-svid.v1`
- **Corpus:** `src/ada_ledger/_conformance_spiffe_jwt_svid_v1.json`
- **Runner:** `src/ada_ledger/conformance.py`
- **Specification:** `docs/adversarial-conformance-v1.md`
- **Coverage:** 22 positive-control and adversarial test vectors
- **License for these named conformance assets:** Apache-2.0

## Run

```bash
python -m pip install -e ".[test]"
adae-conformance --verbose --json-out build/adae-conformance.json --junit-out build/adae-conformance.xml
```

To test another implementation, provide a Python adapter factory that returns an object with `evaluate(request)`, then run:

```bash
adae-conformance --target my_adapter:build_target --verbose
```

The adapter receives one isolated probe at a time. It does not receive the expected decision. Probes use ephemeral test keys and a test-only trust bundle; they must never be connected to production issuer trust or real side-effecting tools.

Passing the suite means the implementation matched this vector set. It is not certification, a production security audit, or proof of runtime/TEE attestation. Cross-layer binding, delegated authority, revocation/replay, OAuth actor-chain, and version-pinned WIMSE profiles are separate planned suites.

See [the suite specification](docs/adversarial-conformance-v1.md) for the adapter contract, safety boundary, standards references, coverage limits, and contribution rules. See [the conformance license notice](CONFORMANCE-LICENSES.md) for the file-level license scope.
