# ADAE 0.21 conformance profile

This corpus is independent of the Python runtime: each JSON vector contains its suite, identifier, input, deterministic evaluation time, and expected outcome. The reference implementation is `ada_ledger`; other implementations may use the HTTP adapter contract in [`adapter.py`](adapter.py).

## Corpus suites

- `delegation`: signed envelope parsing, chain linkage and verification.
- `attenuation`: parent-to-child scope, time, hop, call and spend ceilings.
- `binding`: terminal delegatee proof-of-possession and cross-layer binding.
- `revocation`: typed revocation request authorization and scope.
- `receipts`: JWS receipt verification.
- `checkpoints`: signed transparency checkpoints, witness quorum, inclusion and consistency proofs.
- `liability` (legacy suite name): cross-organization responsibility statements, dual-signature and terms binding.

The exact counts, filenames, SHA-256 fingerprints and vector identifiers are recorded in [`manifest.json`](manifest.json). `python tools/check_021_conformance_manifest.py` verifies that record; `python -m conformance.runner check-vectors` additionally proves that the committed vector corpus is reproducible from the generator.

## Run

```bash
python -m conformance.runner check-vectors
python -m conformance.runner run --target local --report build/conformance/adae-021.json
python -m conformance.runner run --target http --url https://conformance.example.test --report build/conformance/hosted.json
```

The HTTP endpoint receives `POST /conformance/{suite}` with one complete vector as JSON and returns `{"valid": true|false, "reason": "stable-code"}`. Transport failures or malformed responses are adapter errors and fail the run. Do not expose this endpoint to an untrusted network without an authenticated, isolated gateway. The local CLI does not provide production authentication.

The corpus is test material, not a proof of full protocol compliance or security certification. A passing report must identify the commit, target implementation, environment, report timestamp, vector count and failed count.
