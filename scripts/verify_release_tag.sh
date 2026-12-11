#!/bin/sh
# Verify the checked-out release against the repository's approved OpenPGP keys.
set -eu

: "${ADAE_RELEASE_SIGNING_PUBLIC_KEY:?Configure the approved release signing public key in repository variables}"
tag_ref="refs/tags/${1:?Pass the release tag name}"
if [ "$(git rev-parse --verify "$tag_ref^{commit}")" != "$(git rev-parse --verify HEAD)" ]; then
  echo "ERROR: release tag does not point to the checked-out commit" >&2
  exit 1
fi

# Only explicitly approved keys are available to Git in this GnuPG home.
GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'gpgconf --kill all; rm -rf -- "$GNUPGHOME"' EXIT
printf '%s\n' "$ADAE_RELEASE_SIGNING_PUBLIC_KEY" > "$GNUPGHOME/release-keys.asc"
gpg --batch --import-options import-minimal --import "$GNUPGHOME/release-keys.asc"
git -c gpg.format=openpgp -c gpg.openpgp.program=gpg verify-tag "$tag_ref"
