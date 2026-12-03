# Releasing ADAE

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:0793f0ec8c72981467cf50b9d6aaaf72a6b0373f24e873486c229df9f2e96ed2 -->

Pushing a version tag starts the [GitHub Release workflow](.github/workflows/release.yml). It builds the wheel and source distribution, generates a CycloneDX SBOM, attests and signs the artifacts, then publishes them to [GitHub Releases](https://github.com/shshhsdans-alt/ADAE/releases). PyPI publishing is disabled.

## Cut a release

1. Verify that the target commit is on `main` and that CI, including `pip-audit`, passed.
2. Confirm the tag matches the package version in `pyproject.toml`. For version 0.21.0, run:

   ```bash
   git fetch origin main
   git tag -a v0.21.0 origin/main -m "ADAE 0.21.0"
   git push origin refs/tags/v0.21.0
   ```

   Use `-s` instead of `-a` if you have configured a signing key.

3. Check the Release workflow and confirm that the wheel, sdist, SBOM, and Sigstore bundles are attached to the GitHub release. Add release notes for security fixes and breaking changes.
4. To verify an artifact's provenance, run `gh attestation verify <file> --repo shshhsdans-alt/ADAE`. To verify a Sigstore bundle, run `python -m sigstore verify github <file> --bundle <file>.sigstore.json --repository shshhsdans-alt/ADAE --ref refs/tags/v0.21.0`.

## Future PyPI Trusted Publishing

Before adding PyPI publishing back to the workflow, configure the GitHub environment `pypi` for version tags, with a maintainer approval rule, and register a trusted publisher on PyPI. Use a pending publisher if the project has never been published.

| PyPI field | Value |
|---|---|
| Project name | `agent-delegation-attestation-ledger` |
| Owner | `shshhsdans-alt` |
| Repository name | `ADAE` |
| Workflow filename | `release.yml` |
| Environment name | `pypi` |

Use short-lived OIDC credentials when restoring the publishing job. Protect version tags from unintended creation, updates, and deletion using a tag ruleset.

<!-- /coderabbit-ai-generated:v1 -->
