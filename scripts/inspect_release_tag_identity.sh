#!/usr/bin/env bash
# Inspect a first keyless tag in a disposable clone without changing the source repo.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: inspect_release_tag_identity.sh TAG [OIDC_ISSUER]" >&2
  exit 2
fi

tag="$1"
issuer="${2:-https://oauth2.sigstore.dev/auth}"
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
if [[ "$(git -C "$repo_root" cat-file -t "refs/tags/${tag}")" != "tag" ]]; then
  echo "ERROR: release tag must be annotated" >&2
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
if [[ "$(git -C "$inspection_repo" cat-file -t "refs/tags/${tag}")" != "tag" ]]; then
  echo "ERROR: annotated tag was not copied to the isolated inspection clone" >&2
  exit 1
fi

# go-git v5.19 does not recognize the objectformat extension. Remove it only
# from this disposable clone; the user's source repository remains untouched.
git -C "$inspection_repo" config --local --unset extensions.objectformat
(
  cd "$inspection_repo"
  gitsign verify-tag \
    --certificate-identity-regexp '.*' \
    --certificate-oidc-issuer "$issuer" \
    "$tag"
)
