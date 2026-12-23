# Delegation-chain v1 snapshot from ead4aea

This directory holds one fixed copy of the 29 delegation-chain v1 vectors.
They were generated once from commit `ead4aea` (full SHA-256 commit id in `manifest.json`) at 2026-12-23T18:40:34Z.
The generator is `src/adae_conformance/delegation_chain_v1.py`.
The script that wrote this directory is `tools/delegation_chain_snapshot/generate.py`.

The live generator makes fresh keys and uses the current time on every run.
This snapshot lets another implementation read fixed inputs without running ADAE code.
It was requested in danielcarredano/ADAE#82.

## Files

- `vectors/DEL-001.json` to `vectors/DEL-029.json`: one vector each. Each holds the case metadata and the exact request the reference verifier reads.
- `manifest.json`: each file with its SHA-256 digest and expected decision. It also lists the generator commit and the generation time in UTC. It lists the public keys each vector needs: the trusted root key and the delegatee signing key of each hop.
- `adae-results.json`: the reading of ADAE's reference verifier (`ada_ledger.delegation.verify_delegation_chain`) on each file.

## Keys

The keys are ephemeral Ed25519 test keys. Each vector has its own keys.
Private keys were discarded after signing and are not committed.
DEL-027 carries a placeholder `"d": "not-a-real-private-key"` on purpose. It is the private-key-material vector and the verifier must refuse it.

## Time

Each request carries its own `now`. A verifier must use that value and not the wall clock.
Validity windows are relative to that `now`.

## Status

Alpha test data. Not independently reviewed.
Do not use these keys or vectors for anything other than testing.

## Check

`tests/test_delegation_chain_snapshot.py` checks the count of 29 and each digest in the manifest.
It checks that no private key is committed and that every untouched hop links to its parent.
It runs the reference verifier on each file.
