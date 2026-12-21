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
tag_oid=$(git rev-parse --verify "$tag_ref")

if [ "$(git cat-file -t "$tag_oid")" != "tag" ]; then
  echo "ERROR: release tags must be annotated signed tag objects" >&2
  exit 1
fi
tag_target_type="$(git cat-file -p "$tag_oid" | awk '$1 == "type" && !found { print $2; found = 1 }')"
if [ "$tag_target_type" != "commit" ]; then
  echo "ERROR: release tag must point directly to a commit" >&2
  exit 1
fi

tag_commit="$(git rev-parse --verify "$tag_oid^{commit}")"
head_commit="$(git rev-parse --verify 'HEAD^{commit}')"
if [ "$tag_commit" != "$head_commit" ]; then
  echo "ERROR: release tag does not point to the checked-out commit" >&2
  exit 1
fi

# The pinned go-git reader cannot parse SHA-256 pack indexes. Let native Git
# read the objects, then verify the identical loose objects in a private repo.
# Never change the checkout's object format or its pack files.
test "$(git rev-parse --show-object-format)" = sha256
verify_dir=$(mktemp -d)
trap 'rm -rf -- "$verify_dir"' EXIT
trap 'exit 1' HUP INT TERM
git init -q --object-format=sha256 "$verify_dir"
for kind in commit tag; do
  case "$kind" in
    commit) oid=$tag_commit ;;
    tag) oid=$tag_oid ;;
  esac
  git cat-file "$kind" "$oid" > "$verify_dir/object"
  copied=$(git -C "$verify_dir" hash-object -t "$kind" -w --stdin < "$verify_dir/object")
  test "$copied" = "$oid"
done
(
  cd "$verify_dir"
  git update-ref "$tag_ref" "$tag_oid"
  # The SHA-256 build of gitsign still uses go-git's v5 extension validator.
  git config --local --unset extensions.objectformat
  gitsign verify-tag \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer "$issuer" \
    "$tag"
)
test "$(git rev-parse --verify "$tag_ref")" = "$tag_oid"

if ! git fetch --no-tags origin refs/heads/main:refs/remotes/origin/main; then
  echo "ERROR: could not refresh origin/main after signature verification" >&2
  exit 1
fi
main_commit="$(git rev-parse --verify 'refs/remotes/origin/main^{commit}')"
if [ "$tag_commit" != "$main_commit" ]; then
  echo "ERROR: release tag no longer points to the latest origin/main tip" >&2
  exit 1
fi
