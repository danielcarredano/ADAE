# Portable delegation conformance

Run from the checkout: `python conformance/run.py python conformance/reference.py` in an environment with ADAE installed. Substitute a local adapter command to check another implementation. Each case gets a fresh process, reads a single JSON object on stdin and must return exactly one JSON object on stdout: `{"decision":"allow"}` or `{"decision":"deny"}`. Malformed output, exceptions, timeouts and disagreement fail the run. No network target is required.

The Apache-2.0 corpora use fixed public fixtures and frozen clocks. Each request includes an operation: delegation checks signed envelopes and scope; binding checks a fixture TLS peer and verified SVID against the terminal principal and relay policy; cascade checks whether the target remains usable after applying verified revocations to its dependencies and ancestors. Inputs modelling an authenticated peer or verified revocation are preconditions, not evidence of a live TLS handshake or a valid revocation signature. See tests/ for cryptographic verification, PostgreSQL races, responsibility and witness checks. New adapters must pass all three profiles.


## Revocation timing at the enforcement point

The cascade profile judges revocation state at the time the enforcement point receives an action. `now_epoch` is that receipt time. An action dispatched before a revocation took effect but received after it is denied (`dispatched-before-received-after-effective`). The paired control `dispatched-and-received-before-effective` is allowed because the revocation is not yet active at receipt. The dispatch time is recorded in each case's `note` and is not an input. Work admitted before revocation that completes afterward needs outcome evidence and is outside this profile.
