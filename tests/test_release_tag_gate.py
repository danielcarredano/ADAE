"""Exercise the release tag gate with disposable local Git/GPG fixtures.

A PATH-injected gitsign shim checks the verifier's identity/issuer arguments and
uses an isolated GPG keyring to exercise the wrapper's allow-list behavior.
Production invokes pinned gitsign, which verifies the real Sigstore/Fulcio/Rekor
certificate and transparency claims.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_release_tag.sh"
IDENTITY = "release-approver@example.test"
ISSUER = "https://github.com/login/oauth"


def _run(
    *args: str,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, cwd=cwd, env=env, check=False, capture_output=True, text=True, timeout=timeout
    )


def _generate_key(home: Path, name: str) -> str:
    home.mkdir(mode=0o700)
    result = _run(
        "gpg",
        "--homedir",
        str(home),
        "--batch",
        "--pinentry-mode",
        "loopback",
        "--passphrase",
        "",
        "--quick-generate-key",
        name,
        "ed25519",
        "sign",
        "1d",
    )
    assert result.returncode == 0, result.stderr
    listing = _run("gpg", "--homedir", str(home), "--batch", "--with-colons", "--list-secret-keys")
    assert listing.returncode == 0, listing.stderr
    return next(line.split(":")[9] for line in listing.stdout.splitlines() if line.startswith("fpr:"))


def _git(repo: Path, *args: str, env: dict[str, str]) -> str:
    result = _run("git", *args, cwd=repo, env=env)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_release_tag_gate_rejects_unsigned_unapproved_and_mismatched_tags(tmp_path: Path) -> None:
    if not shutil.which("gpg"):
        pytest.skip("GnuPG is required for isolated release-tag gate fixtures")

    approved_home = tmp_path / "approved-signer"
    unapproved_home = tmp_path / "unapproved-signer"
    verifier_home = tmp_path / "approved-only-verifier"
    approved_fpr = _generate_key(approved_home, "ADAE Approved Test Signer <approved@example.test>")
    unapproved_fpr = _generate_key(unapproved_home, "ADAE Unapproved Test Signer <unapproved@example.test>")
    verifier_home.mkdir(mode=0o700)

    public_key = tmp_path / "approved-public-key.gpg"
    exported = _run(
        "gpg",
        "--homedir",
        str(approved_home),
        "--batch",
        "--output",
        str(public_key),
        "--export",
        approved_fpr,
    )
    assert exported.returncode == 0, exported.stderr
    imported = _run(
        "gpg", "--homedir", str(verifier_home), "--batch", "--import", str(public_key)
    )
    assert imported.returncode == 0, imported.stderr

    repo = tmp_path / "repo"
    repo.mkdir()
    base_env = os.environ.copy()
    base_env["GNUPGHOME"] = str(approved_home)
    _git(repo, "init", "--object-format=sha256", env=base_env)
    _git(repo, "config", "user.name", "ADAE Release Test", env=base_env)
    _git(repo, "config", "user.email", IDENTITY, env=base_env)
    (repo / "payload.txt").write_text("release commit one\n", encoding="utf-8")
    _git(repo, "add", "payload.txt", env=base_env)
    _git(repo, "commit", "-m", "release commit one", env=base_env)
    first_commit = _git(repo, "rev-parse", "HEAD", env=base_env)
    _git(repo, "update-ref", "refs/remotes/origin/main", first_commit, env=base_env)

    # Prepare a newer main commit without moving the checked-out/tagged commit.
    (repo / "payload.txt").write_text("release commit two\n", encoding="utf-8")
    _git(repo, "add", "payload.txt", env=base_env)
    _git(repo, "commit", "-m", "release commit two", env=base_env)
    second_commit = _git(repo, "rev-parse", "HEAD", env=base_env)
    _git(repo, "reset", "--hard", first_commit, env=base_env)

    # Fake gitsign and the final main fetch so the test can model a concurrent
    # main advance after signature verification but before the final comparison. The shim verifies the supplied
    # certificate claims and cryptographically checks against the allow-listed
    # test keyring. The production command is the pinned gitsign verifier.
    shim_dir = tmp_path / "bin"
    shim_dir.mkdir()
    shim = shim_dir / "gitsign"
    shim.write_text(
        """#!/bin/sh
set -eu
[ "$1" = "verify-tag" ] || exit 64
shift
identity= issuer= tag=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --certificate-identity) identity="$2"; shift 2 ;;
    --certificate-oidc-issuer) issuer="$2"; shift 2 ;;
    *) tag="$1"; shift ;;
  esac
done
[ "$identity" = "$EXPECTED_IDENTITY" ] || exit 65
[ "$issuer" = "$EXPECTED_ISSUER" ] || exit 66
# The production reader cannot handle a SHA-256 pack index.
test -z "$(find .git/objects/pack -name '*.idx' -print -quit)" || exit 67
git config --local extensions.objectformat sha256
exec git -c gpg.format=openpgp -c gpg.openpgp.program=gpg verify-tag "$tag"
""",
        encoding="utf-8",
    )
    shim.chmod(0o755)

    real_git = shutil.which("git")
    assert real_git is not None
    git_shim = shim_dir / "git"
    git_shim.write_text(
        """#!/bin/sh
set -eu
if [ "${1:-}" = "fetch" ]; then
  [ "$#" -eq 4 ] || exit 71
  [ "$2" = "--no-tags" ] || exit 72
  [ "$3" = "origin" ] || exit 73
  [ "$4" = "refs/heads/main:refs/remotes/origin/main" ] || exit 74
  if [ "${MOCK_FETCH_FAIL:-0}" = "1" ]; then
    echo "simulated origin/main fetch failure" >&2
    exit 75
  fi
  next_main="$(cat "$MOCK_FETCH_MAIN_FILE")"
  exec "$REAL_GIT" update-ref refs/remotes/origin/main "$next_main"
fi
exec "$REAL_GIT" "$@"
""",
        encoding="utf-8",
    )
    git_shim.chmod(0o755)
    fetch_main_file = tmp_path / "mock-origin-main.txt"
    fetch_main_file.write_text(first_commit + "\n", encoding="utf-8")

    verify_env = os.environ.copy()
    verify_env.update(
        {
            "PATH": f"{shim_dir}{os.pathsep}{verify_env['PATH']}",
            "REAL_GIT": real_git,
            "MOCK_FETCH_MAIN_FILE": str(fetch_main_file),
            "GNUPGHOME": str(verifier_home),
            "ADAE_RELEASE_SIGNING_IDENTITY": IDENTITY,
            "ADAE_RELEASE_SIGNING_OIDC_ISSUER": ISSUER,
            "EXPECTED_IDENTITY": IDENTITY,
            "EXPECTED_ISSUER": ISSUER,
        }
    )

    # Positive control: approved signer, annotated tag, exact HEAD and origin/main.
    _git(
        repo,
        "-c",
        "user.signingkey=" + approved_fpr,
        "-c",
        "gpg.program=gpg",
        "-c",
        "gpg.format=openpgp",
        "tag",
        "-s",
        "v-approved",
        "-m",
        "approved",
        env=base_env,
    )
    # Actions checks out a packed repository. Require a real pack in the
    # source and loose objects in the isolated verification directory.
    _git(repo, "repack", "-ad", env=base_env)
    assert list((repo / ".git/objects/pack").glob("*.idx"))
    approved = _run("sh", str(SCRIPT), "v-approved", cwd=repo, env=verify_env)
    assert approved.returncode == 0, approved.stderr
    assert _git(repo, "config", "--local", "--get", "extensions.objectformat", env=verify_env) == "sha256"

    # Large annotated-tag messages must be fully consumed before header parsing.
    large_message = tmp_path / "large-tag-message.txt"
    large_message.write_text("large release tag\\n" + "x" * 150_000, encoding="utf-8")
    _git(
        repo,
        "-c",
        "user.signingkey=" + approved_fpr,
        "-c",
        "gpg.program=gpg",
        "-c",
        "gpg.format=openpgp",
        "tag",
        "-s",
        "-F",
        str(large_message),
        "v-large-message",
        env=base_env,
    )
    large_tag = _run("sh", str(SCRIPT), "v-large-message", cwd=repo, env=verify_env)
    assert large_tag.returncode == 0, large_tag.stderr

    # A nested annotated tag is not a direct commit target and must fail before
    # the signature verifier is called.
    _git(repo, "tag", "-a", "v-inner", "-m", "inner tag", env=base_env)
    _git(repo, "tag", "-a", "v-nested", "v-inner", "-m", "nested tag", env=base_env)
    nested = _run("sh", str(SCRIPT), "v-nested", cwd=repo, env=verify_env)
    assert nested.returncode != 0
    assert "must point directly to a commit" in nested.stderr

    # A failed final fetch is a hard failure even when signature verification succeeds.
    fetch_failure = _run(
        "sh",
        str(SCRIPT),
        "v-approved",
        cwd=repo,
        env=verify_env | {"MOCK_FETCH_FAIL": "1"},
    )
    assert fetch_failure.returncode != 0
    assert "could not refresh origin/main" in fetch_failure.stderr
    assert _git(repo, "config", "--local", "--get", "extensions.objectformat", env=verify_env) == "sha256"

    # A concurrent main advance during signature verification is observed by
    # the post-signature fetch and prevents publication.
    _git(
        repo,
        "-c",
        "user.signingkey=" + approved_fpr,
        "-c",
        "gpg.program=gpg",
        "-c",
        "gpg.format=openpgp",
        "tag",
        "-s",
        "v-stale-main",
        "-m",
        "stale main",
        env=base_env,
    )
    fetch_main_file.write_text(second_commit + "\n", encoding="utf-8")
    stale_main = _run("sh", str(SCRIPT), "v-stale-main", cwd=repo, env=verify_env)
    assert stale_main.returncode != 0
    assert "latest origin/main tip" in stale_main.stderr

    # Restore a fresh main baseline so the following cases exercise signature
    # rejection, not the stale-main guard above.
    fetch_main_file.write_text(first_commit + "\n", encoding="utf-8")
    _git(repo, "update-ref", "refs/remotes/origin/main", first_commit, env=base_env)

    # Unsigned annotated tags must not pass the verifier.
    _git(repo, "tag", "-a", "v-unsigned", "-m", "unsigned", env=base_env)
    unsigned = _run("sh", str(SCRIPT), "v-unsigned", cwd=repo, env=verify_env)
    assert unsigned.returncode != 0
    assert _git(repo, "config", "--local", "--get", "extensions.objectformat", env=verify_env) == "sha256"

    # A signature from a key absent from the allow-listed verifier keyring fails.
    unapproved_env = base_env | {"GNUPGHOME": str(unapproved_home)}
    _git(
        repo,
        "-c",
        "user.signingkey=" + unapproved_fpr,
        "-c",
        "gpg.program=gpg",
        "-c",
        "gpg.format=openpgp",
        "tag",
        "-s",
        "v-unapproved",
        "-m",
        "unapproved",
        env=unapproved_env,
    )
    unapproved = _run("sh", str(SCRIPT), "v-unapproved", cwd=repo, env=verify_env)
    assert unapproved.returncode != 0

    # Lightweight tags are rejected before invoking the signature verifier.
    _git(repo, "tag", "v-lightweight", env=base_env)
    lightweight = _run("sh", str(SCRIPT), "v-lightweight", cwd=repo, env=verify_env)
    assert lightweight.returncode != 0

    # A signed tag pointing at the prior commit fails the checked-out HEAD binding.
    _git(repo, "reset", "--hard", second_commit, env=base_env)
    _git(repo, "update-ref", "refs/remotes/origin/main", second_commit, env=base_env)
    fetch_main_file.write_text(second_commit + "\n", encoding="utf-8")
    _git(
        repo,
        "-c",
        "user.signingkey=" + approved_fpr,
        "-c",
        "gpg.program=gpg",
        "-c",
        "gpg.format=openpgp",
        "tag",
        "-s",
        "v-mismatch",
        first_commit,
        "-m",
        "mismatch",
        env=base_env,
    )
    mismatch = _run("sh", str(SCRIPT), "v-mismatch", cwd=repo, env=verify_env)
    assert mismatch.returncode != 0
