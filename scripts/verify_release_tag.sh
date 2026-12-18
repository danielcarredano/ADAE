#!/bin/sh
# Verify an annotated Sigstore/gitsign tag by identity, issuer, and target commit.
set -eu

identity="$(printenv ADAE_RELEASE_SIGNING_IDENTITY || true)"
issuer="$(printenv ADAE_RELEASE_SIGNING_OIDC_ISSUER || true)"
if [ -z "$identity" ] || [ -z "$issuer" ]; then
  echo "ERROR: approved Sigstore identity and OIDC issuer variables are required" >&2
  exit 1
fi
if [ "$#" -ne 1 ]; then
  echo "Usage: verify_release_tag.sh TAG" >&2
  exit 2
fi
tag="$1"
case "$tag" in
  v?*) ;;
  *) echo "ERROR: expected a version tag starting with v" >&2; exit 2 ;;
esac
tag_ref="refs/tags/$tag"
git check-ref-format "$tag_ref"

if [ "$(git cat-file -t "$tag_ref")" != "tag" ]; then
  echo "ERROR: release tags must be annotated signed tag objects" >&2
  exit 1
fi
tag_target_type="$(git cat-file -p "$tag_ref" | awk '$1 == "type" && !found { print $2; found = 1 }')"
if [ "$tag_target_type" != "commit" ]; then
  echo "ERROR: release tag must point directly to a commit" >&2
  exit 1
fi

tag_commit="$(git rev-parse --verify "$tag_ref^{commit}")"
head_commit="$(git rev-parse --verify 'HEAD^{commit}')"
if [ "$tag_commit" != "$head_commit" ]; then
  echo "ERROR: release tag does not point to the checked-out commit" >&2
  exit 1
fi

# gitsign v0.18.1 uses go-git v5.19.x. Compile it with the sha256 build tag
# (32-byte object IDs), then temporarily hide the objectformat extension from
# go-git's v5 extension validator. Restore the exact local config value on exit.
object_format="$(git config --local --get extensions.objectformat || true)"
if [ "$object_format" != "sha256" ]; then
  echo "ERROR: release verification requires a SHA-256 Git repository" >&2
  exit 1
fi
restore_object_format() {
  status=$?
  trap - EXIT HUP INT TERM
  if ! git config --local extensions.objectformat "$object_format"; then
    echo "ERROR: failed to restore extensions.objectformat=sha256" >&2
    exit 1
  fi
  exit "$status"
}
# An EXIT trap alone does not run when a POSIX sh is killed by a signal.
# Restore on HUP, INT and TERM too, then exit with the conventional 128+N.
restore_object_format_on_signal() {
  trap - EXIT HUP INT TERM
  if ! git config --local extensions.objectformat "$object_format"; then
    echo "ERROR: failed to restore extensions.objectformat=sha256" >&2
  fi
  exit "$1"
}
trap restore_object_format EXIT
trap 'restore_object_format_on_signal 129' HUP
trap 'restore_object_format_on_signal 130' INT
trap 'restore_object_format_on_signal 143' TERM
git config --local --unset extensions.objectformat

# gitsign validates the signature, Fulcio chain, transparency proof, identity,
# and OIDC issuer. Git's generic verify-tag command does not enforce these claims.
gitsign verify-tag \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" \
  "$tag"

# Restore SHA-256 repository configuration before the network fetch. The
# fetch below is the authoritative freshness check and runs after signature
# verification, immediately before the tag/main comparison.
if ! git config --local extensions.objectformat "$object_format"; then
  echo "ERROR: failed to restore extensions.objectformat=sha256" >&2
  exit 1
fi
trap - EXIT HUP INT TERM

if ! git fetch --no-tags origin refs/heads/main:refs/remotes/origin/main; then
  echo "ERROR: could not refresh origin/main after signature verification" >&2
  exit 1
fi
main_commit="$(git rev-parse --verify 'refs/remotes/origin/main^{commit}')"
if [ "$tag_commit" != "$main_commit" ]; then
  echo "ERROR: release tag no longer points to the latest origin/main tip" >&2
  exit 1
fi
