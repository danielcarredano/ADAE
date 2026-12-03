# Conformance asset licensing

The following files are made available under the Apache License, Version 2.0, reproduced in `CONFORMANCE-LICENSE`:

- `CONFORMANCE.md`
- `CONFORMANCE-LICENSES.md`
- `conformance/requirements.txt`
- `src/adae_conformance/__init__.py`
- `src/adae_conformance/runner.py`
- `src/adae_conformance/spiffe_jwt_svid_v1.json`
- `src/adae_conformance/delegation_chain_v1.py`
- `src/adae_conformance/delegation_chain_v1.json`
- `src/adae_conformance/cross_layer_binding_v1.py`
- `src/adae_conformance/cross_layer_binding_v1.json`
- `src/adae_conformance/revocation_freshness_v1.py`
- `src/adae_conformance/revocation_freshness_v1.json`
- `src/adae_conformance/revocation_event_v1.py`
- `src/adae_conformance/revocation_event_v1.json`
- `src/adae_conformance/revocation_request_v1.py`
- `src/adae_conformance/revocation_epoch_chain_v1.py`
- `src/adae_conformance/revocation_epoch_chain_v1.json`
- `interop/go/testdata/revocation_epoch_chain_v1.json` (shared epoch/event snapshot inputs and expected decisions for the independent Go implementation)
- `tests/test_revocation_epoch_chain.py`
- `tests/test_revocation_epoch_chain_conformance.py`
- `interop/go/revocation_epoch_chain_conformance_test.go`
- `src/adae_conformance/revocation_request_v1.json`
- `interop/go/testdata/revocation_request_v1.json` (shared signed request inputs and expected decisions for the independent Go implementation)
- `interop/go/testdata/revocation_event_v1.json` (verbatim copy of the published signed revocation-event corpus)
- `docs/revocation-event-conformance-v1.md`
- `docs/revocation-request-conformance-v1.md`
- `docs/revocation-epoch-chain-conformance-v1.md`
- `tests/test_revocation_request_conformance.py`
- `tests/test_revocation_event_conformance.py`
- `interop/go/testdata/revocation_freshness_v1.json` (verbatim copy of the published revocation freshness corpus)
- `docs/adversarial-conformance-v1.md`
- `docs/delegation-chain-conformance-v1.md`
- `docs/cross-layer-binding-conformance-v1.md`
- `docs/revocation-freshness-conformance-v1.md`
- `tests/test_conformance.py`
- `tests/test_delegation_conformance.py`
- `tests/test_cross_layer_binding_conformance.py`
- `tests/test_revocation_freshness_conformance.py`

This is a file-level license grant for the conformance runner, corpus, specification and associated tests only. It does **not** relicense the ADAE product core, the rest of this repository, its database migrations, deployment code, or other files. The project's general package metadata remains proprietary unless another file expressly states otherwise.

SPDX identifiers are included in the licensed source files. For the exact grant and conditions, read `CONFORMANCE-LICENSE`.
