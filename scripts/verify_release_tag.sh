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
tag_ref="refs/tags/$tag"

if [ "$(git cat-file -t "$tag_ref")" != "tag" ]; then
  echo "ERROR: release tags must be annotated signed tag objects" >&2
  exit 1
fi

tag_commit="$(git rev-parse --verify "$tag_ref^{commit}")"
head_commit="$(git rev-parse --verify 'HEAD^{commit}')"
main_commit="$(git rev-parse --verify 'refs/remotes/origin/main^{commit}')"
if [ "$tag_commit" != "$head_commit" ]; then
  echo "ERROR: release tag does not point to the checked-out commit" >&2
  exit 1
fi
if [ "$tag_commit" != "$main_commit" ]; then
  echo "ERROR: release tag does not point to the current origin/main commit" >&2
  exit 1
fi

# gitsign validates the signature, Fulcio chain, transparency proof, identity,
# and OIDC issuer. Git's generic verify-tag command does not enforce these claims.
gitsign verify-tag \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" \
  "$tag"
