# Changelog

All notable changes to ADAE are recorded here. ADAE is alpha software. Versions follow the tags on `main`; see [RELEASING.md](RELEASING.md) for how releases are cut and verified.

## 0.21.4

Changes since v0.21.3.

### Security

- Reject HTTP message signatures at or after their `expires` time in `verify_http_message`. The RFC 9421 library allows a few seconds of clock skew past `expires`; ADAE now treats `expires` as a hard limit, so the helper rejects a stale request on its own instead of relying on the ledger's nonce expiry ([#97](https://github.com/danielcarredano/ADAE/pull/97)).

### Documentation

- Threat model: add residual risks R10 (no intent judgment, [#96](https://github.com/danielcarredano/ADAE/issues/96)), R11 (a retry signed again with a new `action_jti` is indistinguishable from a new order) and R12 (call and spend counts are kept per tenant and delegation and can be doubled across ledgers or tenants).
- README: add a "Known limits" section that lists R10 to R12, and point the release and reviewer links at v0.21.4.
- README: say "aligned with NIST proposed tenets". The compliance mapping now labels the NIST agent identity design tenets as a NIST blog proposal.
- Delegation profile: `max_calls` counts accepted actions, not completed ones ([#102](https://github.com/danielcarredano/ADAE/pull/102)).
- Add this changelog.

### Conformance and examples

- Remove the stale `stale_parent_digest_below` flags and fixture note from the AMEP expected readings ([#94](https://github.com/danielcarredano/ADAE/pull/94)).

### Build and dependencies

- Raise the `ws` override to `^8.23.4` in the trust coordinator worker ([#105](https://github.com/danielcarredano/ADAE/pull/105)).
- CI: rename the step "Set up Go for the independent delegation verifier" to "Set up Go for the separate delegation verifier".
- Bump the package version to 0.21.4 (`pyproject.toml`, the AAT interop report, the specification header). The conformance report's `suite_version` follows the package version.
