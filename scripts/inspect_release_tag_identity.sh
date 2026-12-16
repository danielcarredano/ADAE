#!/usr/bin/env bash
# Inspect a first keyless tag in a disposable clone without changing the source repo.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: ADAE_EXPECTED_RELEASE_SIGNING_IDENTITY=VERIFIED_GITHUB_IDENTITY inspect_release_tag_identity.sh TAG" >&2
  exit 2
fi

tag="$1"
identity="$(printenv ADAE_EXPECTED_RELEASE_SIGNING_IDENTITY || true)"
issuer="$(printenv ADAE_EXPECTED_RELEASE_SIGNING_OIDC_ISSUER || true)"
if [[ -z "$issuer" ]]; then
  issuer="https://github.com/login/oauth"
fi
if [[ -z "$identity" || "$identity" == ".*" ]]; then
  echo "ERROR: set ADAE_EXPECTED_RELEASE_SIGNING_IDENTITY to the independently verified GitHub account identity; signer trust is not learned from the tag" >&2
  exit 1
fi
repo_root="$(git rev-parse --show-toplevel)"
source_format="$(git -C "$repo_root" rev-parse --show-object-format)"
if [[ "$source_format" != "sha256" ]]; then
  echo "ERROR: release tag inspection requires a SHA-256 Git repository" >&2
  exit 1
fi
if ! git -C "$repo_root" check-ref-format "refs/tags/${tag}"; then
  echo "ERROR: invalid release tag name" >&2
  exit 1
fi
tag_ref="refs/tags/$tag"
if [[ "$(git -C "$repo_root" cat-file -t "$tag_ref")" != "tag" ]]; then
  echo "ERROR: release tag must be annotated" >&2
  exit 1
fi
tag_target_type="$(git -C "$repo_root" cat-file -p "$tag_ref" | awk '$1 == "type" && !found { print $2; found = 1 }')"
if [[ "$tag_target_type" != "commit" ]]; then
  echo "ERROR: release tag must point directly to a commit, not another tag or object" >&2
  exit 1
fi
if ! command -v gitsign >/dev/null 2>&1; then
  echo "ERROR: install gitsign with the sha256 build tag before inspection" >&2
  exit 1
fi

inspection_root="$(mktemp -d "${TMPDIR:-/tmp}/adae-release-tag-inspection.XXXXXX")"
inspection_repo="${inspection_root}/repo"
cleanup() {
  rm -rf -- "$inspection_root"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

git clone --local --no-hardlinks --no-checkout --quiet "$repo_root" "$inspection_repo"
clone_format="$(git -C "$inspection_repo" rev-parse --show-object-format)"
if [[ "$clone_format" != "sha256" ]]; then
  echo "ERROR: isolated inspection clone is not SHA-256" >&2
  exit 1
fi
if [[ "$(git -C "$inspection_repo" cat-file -t "$tag_ref")" != "tag" ]]; then
  echo "ERROR: annotated tag was not copied to the isolated inspection clone" >&2
  exit 1
fi
clone_target_type="$(git -C "$inspection_repo" cat-file -p "$tag_ref" | awk '$1 == "type" && !found { print $2; found = 1 }')"
if [[ "$clone_target_type" != "commit" ]]; then
  echo "ERROR: inspected release tag must point directly to a commit" >&2
  exit 1
fi

# go-git v5.19 does not recognize the objectformat extension. Remove it only
# from this disposable clone; the user's source repository remains untouched.
git -C "$inspection_repo" config --local --unset extensions.objectformat
(
  cd "$inspection_repo"
  gitsign verify-tag \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer "$issuer" \
    "$tag"
)
