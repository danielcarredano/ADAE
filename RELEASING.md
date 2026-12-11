# Releasing ADAE

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a145fda9021cf97b38c067a302d2330ae40cd6b0ce6228dbb48801ff4b25e581 -->

Pushing a version tag starts the [GitHub Release workflow](.github/workflows/release.yml). It builds the wheel and source distribution, generates a CycloneDX SBOM, attests and signs the artifacts, then publishes them to [GitHub Releases](https://github.com/shshhsdans-alt/ADAE/releases). PyPI publishing is disabled.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:9f94ffaf0cd74fd03ae331aeeef1c3f60275f146850b82ff4ab5734ddaed97e4 -->

## Cut a release

1. Verify that the target commit is on `main` and that CI, including `pip-audit`, passed.
2. Confirm the tag matches the package version in `pyproject.toml`. For the 0.21.2 alpha candidate, run:

   ```bash
   git fetch origin main
   git tag -s v0.21.2a1 origin/main -m "ADAE 0.21.2 alpha 1"
   git push origin refs/tags/v0.21.2a1
   ```

   Configure an OpenPGP signing key before tagging. A repository administrator must set the Actions repository variable `ADAE_RELEASE_SIGNING_PUBLIC_KEY` to the approved ASCII-armored public signing key before the first release using this workflow. Never put the private key in GitHub. The release build rejects an unsigned tag, a tag signed by an unapproved key, or a tag that does not point to the checked-out commit. Versions with an alpha, beta or release candidate suffix publish as GitHub prereleases without replacing the latest stable release. Publish a new version for corrections to an already signed release.

3. The repository administrator should enable immutable releases and configure a tag ruleset restricting creation, updates and deletion of version tags. This applies to new releases; keep historical tags and signed assets intact. Confirm that the release remains bound to the intended tag and commit.
4. Check the Release workflow and confirm that the wheel, sdist, SBOM, and Sigstore bundles are attached to the GitHub release. Add release notes for security fixes and breaking changes.
5. Run the artifact checks below before announcing the release.

## Verify a release

With GitHub CLI and the Python Sigstore CLI installed, download the assets into an empty directory and verify the wheel, source distribution and SBOM. Replace the tag with the release you intend to install.

```bash
set -e
repo=danielcarredano/ADAE
tag=v0.21.1
# v0.21.0 and v0.21.1 were signed under the former repository name.
signer_repo=shshhsdans-alt/ADAE
gh release download "$tag" --repo "$repo" --pattern '*.whl' --pattern '*.tar.gz' \
  --pattern sbom.cdx.json --pattern '*.sigstore.json'

for file in *.whl *.tar.gz sbom.cdx.json; do
  gh attestation verify "$file" --repo "$signer_repo" \
    --signer-workflow "$signer_repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag"
  python -m sigstore verify github "$file" --bundle "$file.sigstore.json" \
    --repository "$signer_repo" --ref "refs/tags/$tag" \
    --cert-identity "https://github.com/$signer_repo/.github/workflows/release.yml@refs/tags/$tag"
done
```

For future releases signed under the current repository name, set `signer_repo="$repo"`. For a historical SBOM, `pip` and `setuptools` entries describe tools seeded into the old SBOM generation environment; neither is required by the wheel at runtime. New builds verify that the runtime SBOM omits both.

On Python 3.11 or later, install the verified wheel in a virtual environment with `python -m pip install ./*.whl`. For the production host, use the wheel's `host` extra and follow the [host configuration guide](docs/production-host-integration-v1.md).

<!-- /coderabbit-ai-generated:v1 -->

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
