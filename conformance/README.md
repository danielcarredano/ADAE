<!-- coderabbit-ai-generated:v1 -->

# Portable delegation conformance

Run from the checkout: `python conformance/run.py python conformance/reference.py` in an environment with ADAE installed. Substitute a local adapter command to check another implementation. Each case gets a fresh process, reads a single JSON object on stdin and must return exactly one JSON object on stdout: `{"decision":"allow"}` or `{"decision":"deny"}`. Malformed output, exceptions, timeouts and disagreement fail the run. No network target is required.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:03ce326798cce60bfd6372ce436a40fabc7fcad773ae199399fe581481e65950 -->

The Apache-2.0 corpora use fixed public fixtures and frozen clocks. Each request includes an operation: delegation checks signed envelopes and scope; binding checks a fixture TLS peer and verified SVID against the terminal principal and relay policy; cascade checks whether the target remains usable after applying verified revocations to its dependencies and ancestors. Inputs modelling an authenticated peer or verified revocation are preconditions, not evidence of a live TLS handshake or a valid revocation signature. See tests/ for cryptographic verification, PostgreSQL races, responsibility and witness checks. New adapters must pass all three profiles.

<!-- /coderabbit-ai-generated:v1 -->
