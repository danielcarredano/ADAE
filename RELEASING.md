# Releasing ADAE

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a145fda9021cf97b38c067a302d2330ae40cd6b0ce6228dbb48801ff4b25e581 -->

Pushing an approved, signed version tag starts the [GitHub Release workflow](.github/workflows/release.yml). It verifies the keyless Sigstore tag identity, checks that the tag is the current `main` commit, builds the wheel and source distribution, generates a CycloneDX SBOM, attests and signs the artifacts, then publishes them to [GitHub Releases](https://github.com/danielcarredano/ADAE/releases). PyPI publishing is disabled.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:9f94ffaf0cd74fd03ae331aeeef1c3f60275f146850b82ff4ab5734ddaed97e4 -->

## Cut a release

1. Verify that the target commit is the current `main` tip and that all required CI checks, including `pip-audit`, `govulncheck`, and CodeQL, passed.
2. Configure keyless Git signing once on the machine from which you will create release tags. Install the pinned verifier/signer and configure only this repository:

   ```bash
   go install github.com/sigstore/gitsign@v0.18.1
   git config --local gpg.x509.program gitsign
   git config --local gpg.format x509
   ```

   No long-lived private key or public-key file is generated or stored. When you sign a tag, gitsign opens an OIDC browser sign-in and uses an ephemeral key and short-lived Sigstore certificate. For the public Sigstore service, the default OIDC issuer is `https://oauth2.sigstore.dev/auth`; `GITSIGN_CONNECTOR_ID=https://github.com/login/oauth` can select GitHub as the sign-in provider.

3. Confirm that the tag matches the package version in `pyproject.toml`. For the 0.21.2 alpha candidate:

   ```bash
   git fetch origin main
   GITSIGN_CONNECTOR_ID=https://github.com/login/oauth \\
     git tag -s v0.21.2a1 origin/main -m "ADAE 0.21.2 alpha 1"
   git push origin refs/tags/v0.21.2a1
   ```

   The first signed test tag reveals the exact certificate identity (usually an email or URI) to approve. For a one-time inspection only, verify that test tag with `gitsign verify-tag --certificate-identity-regexp '.*' --certificate-oidc-issuer https://oauth2.sigstore.dev/auth v0.21.2a1`; use the identity shown by the verified certificate, not the broad regular expression, for production. A repository administrator must set the Actions variables `ADAE_RELEASE_SIGNING_IDENTITY` and `ADAE_RELEASE_SIGNING_OIDC_ISSUER` to the exact approved identity and issuer. The workflow rejects lightweight/unsigned tags, a different signer or issuer, and tags not bound to the current `main` commit.

   Sigstore certificate claims and signature evidence are recorded in the public transparency log; the certificate can expose the signing identity. Choose an identity/email you are comfortable associating publicly. GitHub does not currently display gitsign's X.509 tag signature as its native “Verified” badge; use `gitsign verify-tag` for certificate-claim verification. Versions with an alpha, beta or release-candidate suffix publish as GitHub prereleases without replacing the latest stable release. Do not rewrite a published tag; use a new version for corrections.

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
