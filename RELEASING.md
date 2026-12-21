# Releasing ADAE

Pushing a version tag starts the [GitHub Release workflow](.github/workflows/release.yml). It builds the wheel and source distribution, generates a CycloneDX SBOM, attests and signs the artifacts, then publishes them to [GitHub Releases](https://github.com/danielcarredano/ADAE/releases). PyPI publishing is disabled.

## Configure signed tags

Before pushing a tag, set the repository Actions variables `ADAE_RELEASE_SIGNING_IDENTITY` and `ADAE_RELEASE_SIGNING_OIDC_ISSUER` to the exact approved Sigstore certificate identity and issuer. Confirm both independently with the release owner. Missing values stop the build. For GitHub OAuth the certificate issuer is `https://github.com/login/oauth`.

Install the SHA-256 build of gitsign and put the Go binary directory on your PATH.

```bash
go install -tags sha256 github.com/sigstore/gitsign@v0.18.1
export PATH="$(go env GOPATH)/bin:$PATH"
```

The workflow verifies the annotated tag against the current tip of `main` before building. It checks the same tag object and refreshes `main` again before publication. If either moves, publication stops.

## Cut a release

Version 0.21.2 was tagged but never published. Its signature is valid, but the pinned verifier could not read SHA-256 pack indexes on the runner. Version 0.21.3 uses native Git to copy the signed tag and target commit into an isolated repository, checks both object IDs, and verifies the original signature there. The original tag remains unchanged.

1. Verify that the target commit is on `main` and that the latest push runs for ADAE CI (including Windows and pip-audit), CodeQL and conformance all passed on that exact commit. Both CI and publication compare the source distribution against Git.
2. Confirm the tag matches the package version in `pyproject.toml`. For the 0.21.3 correction, run:

   ```bash
   set -e
   git fetch --no-tags origin refs/heads/main:refs/remotes/origin/main
   GITSIGN_CONNECTOR_ID=https://github.com/login/oauth git -c gpg.format=x509 -c gpg.x509.program=gitsign tag -s v0.21.3 origin/main -m "ADAE 0.21.3"
   git push origin refs/tags/v0.21.3
   ```

   Versions with an alpha, beta or release candidate suffix publish as GitHub prereleases without replacing the latest stable release. Publish a new version for corrections to an already signed release.

3. The repository administrator should enable immutable releases and protect version tags against unauthorized creation, updates and deletion. Confirm that the release remains bound to the intended tag and commit.
4. Check the Release workflow and confirm that the wheel, sdist, SBOM, and Sigstore bundles are attached to the GitHub release. Add release notes for security fixes and breaking changes.
5. Run the artifact checks below before announcing the release.

## Verify a release

With GitHub CLI, `jq` and the Python Sigstore CLI installed, download the assets into an empty directory and verify the wheel, source distribution and SBOM. Replace the tag with the release you intend to install.

```bash
set -e
repo=danielcarredano/ADAE
tag=v0.21.1
# Releases up to and including v0.21.1 were built before the repository moved to
# danielcarredano/ADAE, so their signing certificates name the previous owner.
# For those tags keep signer_repo at the historical name; for later tags set it to "$repo".
signer_repo=shshhsdans-alt/ADAE
gh release download "$tag" --repo "$repo" --pattern '*.whl' --pattern '*.tar.gz' \
  --pattern sbom.cdx.json --pattern '*.sigstore.json'

for file in *.whl *.tar.gz sbom.cdx.json; do
  gh attestation verify "$file" --repo "$signer_repo" \
    --signer-workflow "$signer_repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag" \
    --format json > "$file.attestation.json"
  jq -e 'all(.[]; .verificationResult.signature.certificate
    | .sourceRepositoryIdentifier == "1478489671"
    and .sourceRepositoryOwnerIdentifier == "251787422")' "$file.attestation.json"
  python -m sigstore verify github "$file" --bundle "$file.sigstore.json" \
    --repository "$signer_repo" --ref "refs/tags/$tag" \
    --cert-identity "https://github.com/$signer_repo/.github/workflows/release.yml@refs/tags/$tag"
done
```

The signer name is fixed inside each Sigstore certificate when the release is built, so it cannot be rewritten after the move. Any release tagged after the move is signed as `danielcarredano/ADAE`.

Names can be renamed and reused. IDs cannot. So also check the numeric IDs in each signing certificate. The source repository ID must be `1478489671` and the source repository owner ID must be `251787422`. These are the Fulcio certificate extensions 1.3.6.1.4.1.57264.1.15 and 1.3.6.1.4.1.57264.1.17. The `jq` check above reads them from the `gh attestation verify` JSON output. A certificate that names `shshhsdans-alt/ADAE` but carries other IDs did not come from this repository. Reject it.

On Python 3.11 or later, install the verified wheel in a virtual environment with `python -m pip install ./*.whl`. For the production host, use the wheel's `host` extra and follow the [host configuration guide](docs/production-host-integration-v1.md).

## Future PyPI Trusted Publishing

Before adding PyPI publishing back to the workflow, configure the GitHub environment `pypi` for version tags, with a maintainer approval rule, and register a trusted publisher on PyPI. Use a pending publisher if the project has never been published.

| PyPI field | Value |
|---|---|
| Project name | `agent-delegation-attestation-ledger` |
| Owner | `danielcarredano` |
| Repository name | `ADAE` |
| Workflow filename | `release.yml` |
| Environment name | `pypi` |

Use short-lived OIDC credentials when restoring the publishing job. Protect version tags from unintended creation, updates, and deletion using a tag ruleset.

