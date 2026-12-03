# Releasing ADAE

Releases are built, attested, signed and published by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a tag matching `v*` is pushed. No long-lived PyPI token exists anywhere: PyPI accepts the upload because of a short-lived OIDC token issued to that exact workflow, in that exact repository, running in the `pypi` environment.

## What a release produces

| Artifact | Where | How to verify |
|---|---|---|
| sdist (`.tar.gz`) and wheel (`.whl`) | PyPI and the GitHub release | `pip download` / release assets |
| CycloneDX 1.6 SBOM (`sbom.cdx.json`) for the built wheel's dependency set | GitHub release | Inspect, or feed to your SCA tool |
| SLSA v1 build provenance for the dists and SBOM | GitHub attestations | `gh attestation verify <file> --repo shshhsdans-alt/New-project-` |
| Sigstore bundles (`*.sigstore.json`) | GitHub release | `python -m sigstore verify github <file> --bundle <file>.sigstore.json --repository shshhsdans-alt/New-project- --ref refs/tags/vX.Y.Z` |
| PEP 740 attestations | PyPI ("Provenance" on the file page) | Shown by PyPI; `pypi-attestations verify pypi ...` |

## One-time setup (owner only)

Do these once, before the first tag. They cannot be done from a pull request.

### 1. Create the `pypi` environment on GitHub

1. Go to **Settings → Environments → New environment**, name it exactly `pypi`, and click **Configure environment**.
2. Under **Deployment protection rules**, tick **Required reviewers** and add `shshhsdans-alt` (a solo maintainer can approve their own deployment; this still gives a deliberate "publish" click). Optionally set a **Wait timer**.
3. Under **Deployment branches and tags**, choose **Selected branches and tags → Add deployment branch or tag rule**, pick **Tag**, and enter `v*`.
4. Do **not** add any secrets to this environment. None are needed.

### 2. Register a pending Trusted Publisher on PyPI

The project does not exist on PyPI yet, so register a *pending* publisher. It turns into a normal Trusted Publisher on the first successful upload.

1. Sign in at <https://pypi.org> with an account that has 2FA enabled.
2. Open **Your account → Publishing** (<https://pypi.org/manage/account/publishing/>).
3. Under **Add a new pending publisher → GitHub**, enter exactly:

   | Field | Value |
   |---|---|
   | PyPI Project Name | `agent-delegation-attestation-ledger` |
   | Owner | `shshhsdans-alt` |
   | Repository name | `New-project-` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

4. Click **Add**.

(Optional) Repeat on <https://test.pypi.org> if you want a dry run; that needs a second job pointed at `repository-url: https://test.pypi.org/legacy/`.

If the project or repository is renamed, update the publisher on PyPI first; otherwise uploads fail closed.

### 3. Protect release tags

In **Settings → Rules → Rulesets → New ruleset → New tag ruleset**: target `v*`, enforcement **Active**, and enable **Restrict creations**, **Restrict updates**, **Restrict deletions** and **Block force pushes**, with yourself on the bypass list. This stops anyone else from creating or moving a release tag.

## Cutting a release

1. Make sure `main` is green, including the **pip-audit** job. A red `pip-audit` is a release blocker; fix or document every advisory before tagging.
2. Update `version` in `pyproject.toml` (and the MCP server version string if it has one) in a pull request; merge it.
3. Tag the merge commit and push the tag:

   ```bash
   git switch main && git pull --ff-only
   git tag -s v0.18.0 -m "ADAE 0.18.0"   # -s signs the tag; use -a if you have no signing key yet
   git push origin v0.18.0
   ```

4. The workflow checks that the tag equals `v` + the `pyproject.toml` version, then builds, generates the SBOM, attests provenance, and waits for your approval on the `pypi` environment. Approve it in the run page (**Review deployments**).
5. After PyPI accepts the upload, the workflow signs the dists and SBOM with Sigstore and creates the GitHub release with all assets and generated notes.
6. Edit the release notes to call out security fixes and any breaking wire-format change.

## If something goes wrong

- **Tag does not match version:** delete the tag (`git push --delete origin vX.Y.Z`), fix the version in a PR, re-tag.
- **PyPI rejects the OIDC token:** the pending publisher fields above must match exactly (owner, repository, `release.yml`, environment `pypi`).
- **A bad release reached PyPI:** PyPI versions are immutable. *Yank* it on PyPI (it stays installable only by exact pin), publish a fixed version, and, if security-relevant, publish an advisory as described in `SECURITY.md`.
