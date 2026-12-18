# Releasing ADAE

Pushing an approved, signed version tag starts the [verified GitHub Release workflow](.github/workflows/release-hardened.yml). It verifies the keyless Sigstore tag identity, checks that the tag is the current `main` commit, builds the wheel and source distribution, generates a CycloneDX SBOM, attests build provenance, signs the artifacts with Sigstore, and publishes them to [GitHub Releases](https://github.com/danielcarredano/ADAE/releases). PyPI publishing is disabled.

The publishing job runs in the protected `release` GitHub environment. A maintainer must approve each run in the Actions tab before assets are signed and published. Create the environment with a required reviewer and a `v*` tag deployment rule before the first release from this workflow.

## One-time repository controls

After PR #35 is merged, run `scripts/apply_github_governance.sh` from a clean, up-to-date `main` checkout while authenticated with GitHub CLI as a repository administrator. The script configures the protected branch and version-tag rules, disables the legacy publisher, enables GitHub immutable releases for future releases, and verifies the resulting settings. It requires `ADAE_INDEPENDENT_REVIEWER_LOGIN` to name one trusted, non-owner collaborator with exactly Write permission; every other non-owner writer and every non-owner maintainer/admin is rejected. GitHub counts required approvals only from reviewers with write access, and Write also permits creating a GitHub Release against an existing tag. GitHub's organization role matrix also requires Write, Maintain, or Admin for both approval of required reviews and creation/editing of releases; Read, Triage, and Moderate cannot approve required reviews. GitHub Enterprise Cloud custom repository roles do not document approval as a separate add-on permission. Moving the repository to an organization alone therefore does not remove this privilege coupling. See [GitHub's role matrix](https://docs.github.com/en/organizations/managing-user-access-to-your-organizations-repositories/managing-repository-roles/repository-roles-for-an-organization) and [custom repository roles](https://docs.github.com/en/enterprise-cloud@latest/organizations/managing-user-access-to-your-organizations-repositories/managing-repository-roles/about-custom-repository-roles). The designated reviewer retains the documented release-writing privilege. New version tags remain owner-only, and a release is official only after its assets pass the documented workflow-attestation and Sigstore verification.

The activation lock is local to the Git common directory: it serializes runs sharing the same checkout, but it is not a repository-wide lock. Perform this one-time migration from one administrator-controlled checkout and coordinate with other repository administrators so only one activation runs at a time. To inspect a retained lock and locate its journal, run `git_common_dir="$(git rev-parse --git-common-dir)"`, then read `"$git_common_dir/adae-governance-activation.lock/owner"` and `"$git_common_dir/adae-governance-activation.lock/recovery_dir"`; inspect the referenced `activation-journal.txt`, saved rulesets, and repository settings. Only after confirming the previous process is gone and reconciling GitHub state, remove `"$git_common_dir/adae-governance-activation.lock"` to permit a retry. Keep the recovery directory as incident evidence. The lock lives at `.git/adae-governance-activation.lock`; each run writes its recovery directory under `.git/adae-governance-recovery/` and records that path in the lock. If a process is killed or the host stops before its exit handler runs, the lock and journal remain. A new invocation reports the prior owner and recovery directory and fails closed. Confirm the prior process is gone, inspect `activation-journal.txt`, the saved rulesets, and `repository-settings.json`, then reconcile live GitHub settings manually before clearing the stale lock. Do not clear it just because the process appears old. GitHub applies settings through separate API writes, not one transaction. On failure, the script does no automatic remote rollback: a read-then-restore sequence could overwrite a concurrent administrator change. It retains the pre-change snapshots and write-ahead journal. After a partial remote write, the lock is deliberately retained to block an unsafe retry. Web commit sign-off and immutable-release protections are never disabled automatically during recovery.


If the process is interrupted after the lock directory is created but before its `owner` and `recovery_dir` files are written, the next run will find a lock with missing metadata. Do not delete it based on age. First confirm that no governance activation process is still running. Inspect every candidate under `.git/adae-governance-recovery/` and compare its `repository`, `main-commit`, and `started-at` files with this repository and the interrupted run. The candidate `owner` file names its directory token. Inspect any snapshots and `activation-journal.txt`. If the journal is absent, the script had not reached its first remote-write step (it writes `preflight snapshots complete` before any GitHub mutation); nevertheless, verify live rulesets and repository settings before retrying. If a journal exists, reconcile every attempted write with live GitHub state. Preserve the recovery directory as evidence. Only after the process is stopped and live state is reconciled, remove the stale `.git/adae-governance-activation.lock` directory; do not delete recovery evidence. If multiple recovery candidates or ambiguous live state remain, stop and have an administrator reconcile them manually.

The resulting branch ruleset requires one approval by someone other than the pull-request author, approval of the most recent push by someone else, resolved review threads, strict required checks, CodeQL results, and DCO sign-off trailers. It has no integration or user bypass actors. Add a second maintainer/team to `.github/CODEOWNERS` once formally designated; until then the independent-approval rule still applies without requiring the sole owner to approve their own changes.

GitHub immutable-release mode applies to releases created after it is enabled; it does not retroactively make existing releases immutable. See [GitHub's immutable release documentation](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/prevent-release-changes).

GitHub also allows a repository writer to draft or publish a release using an existing tag without creating the tag. The activation script therefore permits Write access only for the designated independent reviewer; all other non-owner collaborators must remain at read/triage access, with no non-owner maintain/admin roles. Because that reviewer can technically create a release from an existing tag, retain this as an explicit residual risk and require the trusted owner to verify each release's published signatures and attestations before endorsing it. A release created manually by the trusted owner is also technically possible; it is not an official ADAE release unless every downloaded asset passes the verification steps below. Immutable-release mode protects a release after publication; it does not authenticate the person or workflow that created it.

## Tag-policy scope and failed-release recovery

The tag rules are deliberately split. `ADAE Release Tag Creation` restricts creation of `v*` refs to the repository owner (the only bypass actor on that creation-only ruleset). `ADAE Release Tags` has no bypass actors and prevents updates, non-fast-forward changes, and deletion. The owner cannot use the creation bypass to rewrite or delete an existing release tag. The verified `release-hardened.yml` workflow separately verifies the cryptographic tag signature, exact certificate identity and OIDC issuer, package version, checked-out commit, and the refreshed `origin/main` tip immediately after signature verification. The publishing job checks `main` again after signing/attestation and immediately before creating the GitHub Release; a moved branch makes the run fail rather than publish a stale release. The governance activation disables the legacy `release.yml` workflow globally; older tags therefore cannot execute the publisher definition stored in their historical commit. New release tags must be created only after `release-hardened.yml` is present on protected `main`. The repository owner remains the trusted release operator; a compromised owner account can still sign and publish a malicious release.

Because the version-tag ruleset prevents deleting or rewriting a created `v*` ref, a tag whose workflow fails is **consumed** even when no GitHub Release was published. Do not attempt to repair or delete that tag and do not bypass the ruleset. Correct the cause on `main`, increment the package version, and use a new signed version tag. Record the failed tag and workflow run in the release notes or incident log.

## Deliberate choices and the standing exception

- `require_code_owner_review` is off on purpose. CODEOWNERS routes review requests. It is not a merge gate. Each merge to `main` still requires one approving review and approval of the most recent push.
- `scripts/verify_release_tag.sh` requires the tag to equal the current `origin/main` tip at verify time. A tag on an older commit cannot be verified. This is by design.
- Tag creation has one named bypass account. It is the repository owner `danielcarredano`. This is the one standing exception in the rulesets. Signed-tag verification is the compensating control.

## Cut a release

1. Verify the target is the current `main` tip and all required CI checks, including `pip-audit`, `govulncheck`, and CodeQL, passed.
2. Configure keyless Git signing on the machine used to create release tags:

   ```bash
   go install -tags sha256 github.com/sigstore/gitsign@v0.18.1
   git config --local gpg.x509.program gitsign
   git config --local gpg.format x509
   ```

   No long-lived private key or public-key file is generated or stored. Gitsign uses an OIDC browser sign-in, an ephemeral key, and a short-lived Sigstore certificate. The OIDC token issuer is `https://oauth2.sigstore.dev/auth`; `GITSIGN_CONNECTOR_ID=https://github.com/login/oauth` selects GitHub sign-in, and Fulcio records that connector claim as the certificate issuer.

   Before inspecting the new tag, set ADAE_EXPECTED_RELEASE_SIGNING_IDENTITY to the exact identity already verified on your GitHub account (do not derive trust from the tag being inspected). Set ADAE_EXPECTED_RELEASE_SIGNING_OIDC_ISSUER to https://github.com/login/oauth. Keep the identity value in your local shell; do not commit it to the repository.
   ADAE uses Git SHA-256 object IDs. The release verifier builds gitsign with the `sha256` build tag and temporarily hides `extensions.objectformat` only while go-git v5 reads the repository; an exit trap restores the setting. Verification rejects a repository that is not configured for SHA-256.

3. Confirm that the tag matches the version in `pyproject.toml`. For the v0.22 release candidate, create the signed tag locally but do not push it yet:

   ```bash
   if ! git fetch --no-tags origin refs/heads/main:refs/remotes/origin/main; then
     echo "Could not refresh origin/main; aborting tag creation" >&2
     exit 1
   fi
   GITSIGN_CONNECTOR_ID=https://github.com/login/oauth \
     git tag -s v0.22 refs/remotes/origin/main -m "ADAE 0.22"
   ```

4. Discover the signing-certificate identity locally before the tag is pushed. Run the inspection helper, which clones the repository into a disposable SHA-256 copy and changes only that copy while gitsign verifies:

   ```bash
   scripts/inspect_release_tag_identity.sh v0.22
   ```

   The helper verifies the exact ADAE_EXPECTED_RELEASE_SIGNING_IDENTITY supplied independently and the certificate issuer https://github.com/login/oauth; it refuses an empty or wildcard identity. It also rejects nested annotated tags and requires the tag object to target a commit directly. Gitsign obtains its OIDC token from the Sigstore Dex issuer https://oauth2.sigstore.dev/auth, while Fulcio records the selected GitHub connector (https://github.com/login/oauth) as the certificate issuer. After confirming the output matches the identity you independently selected, set the repository Actions variable ADAE_RELEASE_SIGNING_IDENTITY to that exact value and ADAE_RELEASE_SIGNING_OIDC_ISSUER to https://github.com/login/oauth. The certificate and signature evidence are recorded in the public transparency log and may expose your signing identity.

5. Immediately before pushing, fetch `main` again and confirm that the already-created local tag still points to its current tip. Do not push if this comparison fails:

   ```bash
   if ! git fetch --no-tags origin refs/heads/main:refs/remotes/origin/main; then
     echo "Could not refresh origin/main; aborting tag push" >&2
     exit 1
   fi
   tag_commit="$(git rev-parse --verify "refs/tags/v0.22^{commit}")"
   main_commit="$(git rev-parse --verify "refs/remotes/origin/main^{commit}")"
   if [ "$tag_commit" != "$main_commit" ]; then
     echo "main advanced; do not push this release tag" >&2
     exit 1
   fi
   git push origin refs/tags/v0.22
   ```

   The verifier fetches `origin/main` only after Gitsign validates the signature, then compares the tag with that freshly fetched tip. The publication job fetches and compares `main` again immediately before release creation, so merges during build, attestation, or signing cause publication to stop. As with any remote ref check, the comparison defines a freshness cutoff; a later merge does not retroactively change the check that passed. The `ADAE Release Tag Creation` ruleset restricts version-tag creation to the repository owner; the separate `ADAE Release Tags` ruleset has no bypass actors and prevents updates, non-fast-forward changes, and deletion. Enable immutable releases before publishing. GitHub does not display gitsign X.509 tag signatures as its native GPG/SSH “Verified” badge; use `gitsign verify-tag`. Prereleases do not replace the latest stable release. Never rewrite a published tag; use a new version for corrections.

## Verify a release

With GitHub CLI and the Python Sigstore CLI installed, download the assets into an empty directory and verify the wheel, source distribution and SBOM. Replace the tag with the release you intend to install.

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
  gh attestation verify "$file" --repo "$repo" \
    --signer-workflow "$signer_repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag"
  python -m sigstore verify github "$file" --bundle "$file.sigstore.json" \
    --repository "$signer_repo" --ref "refs/tags/$tag" \
    --cert-identity "https://github.com/$signer_repo/.github/workflows/release.yml@refs/tags/$tag"
done
```

The signer name is fixed inside each Sigstore certificate when the release is built, so it cannot be rewritten after the move. Any release tagged after the move is signed as `danielcarredano/ADAE`.

For future releases, set `signer_repo="$repo"` to the current repository identity and use `.github/workflows/release-hardened.yml` as the signer workflow in both attestation and Sigstore certificate-identity checks.

On Python 3.11 or later, install the verified wheel in a virtual environment with `python -m pip install ./*.whl`. For the production host, use the wheel's `host` extra and follow the [host configuration guide](docs/production-host-integration-v1.md).

## Future PyPI Trusted Publishing

Before adding PyPI publishing back to the workflow, configure the GitHub environment `pypi` for version tags, with a maintainer approval rule, and register a trusted publisher on PyPI. Use a pending publisher if the project has never been published.

| PyPI field | Value |
|---|---|
| Project name | `agent-delegation-attestation-ledger` |
| Owner | `danielcarredano` |
| Repository name | `ADAE` |
| Workflow filename | `release-hardened.yml` |
| Environment name | `pypi` |

Use short-lived OIDC credentials when restoring the publishing job. Protect version tags from unintended creation, updates, and deletion using the repository tag rulesets.
