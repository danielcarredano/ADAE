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


def test_release_verifier_fetches_main_after_signature_and_fails_closed() -> None:
    verifier = SCRIPT.read_text(encoding="utf-8")
    signature = verifier.index("gitsign verify-tag")
    fetch = verifier.index("if ! git fetch --no-tags origin refs/heads/main:refs/remotes/origin/main; then")
    main_read = verifier.index('main_commit="$(git rev-parse --verify')
    comparison = verifier.index('if [ "$tag_commit" != "$main_commit" ]')
    assert signature < fetch < main_read < comparison
    assert "ERROR: could not refresh origin/main after signature verification" in verifier


def test_release_guide_signing_command_has_one_line_continuation() -> None:
    guide = (ROOT / "RELEASING.md").read_text(encoding="utf-8")
    lines = [line for line in guide.splitlines() if line.startswith("   GITSIGN_CONNECTOR_ID=")]
    assert len(lines) == 1
    assert len(lines[0]) - len(lines[0].rstrip("\\")) == 1


def test_release_guide_configures_identity_before_pushing_tag() -> None:
    guide = (ROOT / "RELEASING.md").read_text(encoding="utf-8")
    local_tag = guide.index("git tag -s v0.21.2a1")
    expected_identity = guide.index("ADAE_EXPECTED_RELEASE_SIGNING_IDENTITY")
    inspection = guide.index("scripts/inspect_release_tag_identity.sh v0.21.2a1")
    action_identity = guide.index("ADAE_RELEASE_SIGNING_IDENTITY to that exact value")
    tag_push = guide.index("git push origin refs/tags/v0.21.2a1")
    assert expected_identity < local_tag < inspection < action_identity < tag_push


def test_identity_inspector_uses_disposable_sha256_clone(tmp_path: Path) -> None:
    source = tmp_path / "source-repo"
    source.mkdir()
    env = os.environ.copy()
    _git(source, "init", "--object-format=sha256", env=env)
    _git(source, "config", "user.name", "ADAE Inspector Test", env=env)
    _git(source, "config", "user.email", "inspector@example.test", env=env)
    (source / "payload.txt").write_text("tag inspection\n", encoding="utf-8")
    _git(source, "add", "payload.txt", env=env)
    _git(source, "commit", "-m", "inspection fixture", env=env)
    _git(source, "tag", "-a", "v-inspection", "-m", "inspection fixture", env=env)

    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()
    capture = tmp_path / "gitsign-arguments.txt"
    clone_path = tmp_path / "clone-path.txt"
    stub = stub_bin / "gitsign"
    stub.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        "[ \"$1\" = \"verify-tag\" ] || exit 61\n"
        "[ \"$2\" = \"--certificate-identity\" ] || exit 62\n"
        "[ \"$3\" = \"$EXPECTED_IDENTITY\" ] || exit 63\n"
        "[ \"$4\" = \"--certificate-oidc-issuer\" ] || exit 64\n"
        "[ \"$5\" = \"https://github.com/login/oauth\" ] || exit 65\n"
        "case \\"$6\\" in v-inspection|v-large-inspection) ;; *) exit 66 ;; esac\\n"
        "git config --local --get extensions.objectformat >/dev/null 2>&1 && exit 67\n"
        "pwd > \"$INSPECTOR_CLONE_CAPTURE\"\n"
        "printf '%s\\n' \"$@\" > \"$INSPECTOR_ARGS_CAPTURE\"\n"
        "exit 0\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)

    inspector = ROOT / "scripts" / "inspect_release_tag_identity.sh"
    run_env = env | {
        "PATH": f"{stub_bin}{os.pathsep}{env['PATH']}",
        "INSPECTOR_CLONE_CAPTURE": str(clone_path),
        "INSPECTOR_ARGS_CAPTURE": str(capture),
        "ADAE_EXPECTED_RELEASE_SIGNING_IDENTITY": "inspector@example.test",
        "EXPECTED_IDENTITY": "inspector@example.test",
    }
    result = _run("bash", str(inspector), "v-inspection", cwd=source, env=run_env)
    assert result.returncode == 0, result.stderr
    large_inspection_message = source / "large-inspection-message.txt"
    large_inspection_message.write_text("large tag\\n" + "x" * 150_000, encoding="utf-8")
    _git(source, "tag", "-a", "-F", str(large_inspection_message), "v-large-inspection", env=env)
    large_inspection = _run("bash", str(inspector), "v-large-inspection", cwd=source, env=run_env)
    assert large_inspection.returncode == 0, large_inspection.stderr

    inspected_repo = Path(clone_path.read_text(encoding="utf-8").strip())
    assert inspected_repo != source
    assert not inspected_repo.exists(), "temporary inspection clone should be removed"
    assert _git(source, "config", "--local", "--get", "extensions.objectformat", env=env) == "sha256"
    captured_args = capture.read_text(encoding="utf-8")
    assert "--certificate-identity" in captured_args
    assert "inspector@example.test" in captured_args
    assert "https://github.com/login/oauth" in captured_args
    assert "--certificate-identity-regexp" not in captured_args

    missing_identity = _run(
        "bash",
        str(inspector),
        "v-inspection",
        cwd=source,
        env=run_env | {"ADAE_EXPECTED_RELEASE_SIGNING_IDENTITY": ""},
    )
    assert missing_identity.returncode != 0
    assert "signer trust is not learned from the tag" in missing_identity.stderr

    # A nested annotated tag must not be accepted as a direct commit target.
    _git(source, "tag", "-a", "v-inner", "-m", "inner", env=env)
    _git(source, "tag", "-a", "v-nested", "v-inner", "-m", "nested", env=env)
    nested = _run("bash", str(inspector), "v-nested", cwd=source, env=run_env)
    assert nested.returncode != 0
    assert "must point directly to a commit" in nested.stderr


def test_release_guide_rechecks_main_and_aborts_if_either_fetch_fails() -> None:
    guide = (ROOT / "RELEASING.md").read_text(encoding="utf-8")
    identity_setup = guide.index("ADAE_RELEASE_SIGNING_IDENTITY")
    fetch = "git fetch --no-tags origin refs/heads/main:refs/remotes/origin/main"
    assert guide.count(f"if ! {fetch}; then") == 2
    first_fetch = guide.index(f"if ! {fetch}; then")
    local_tag = guide.index("git tag -s v0.21.2a1")
    second_fetch = guide.rindex(f"if ! {fetch}; then")
    tag_compare = guide.index("refs/tags/v0.21.2a1^{commit}")
    push = guide.index("git push origin refs/tags/v0.21.2a1")
    assert first_fetch < local_tag < identity_setup < second_fetch < tag_compare < push
    assert guide.count("Could not refresh origin/main; aborting") == 2


def test_release_guide_uses_github_certificate_issuer_not_dex_token_issuer() -> None:
    guide = (ROOT / "RELEASING.md").read_text(encoding="utf-8")
    assert "GITSIGN_CONNECTOR_ID=https://github.com/login/oauth" in guide
    assert "ADAE_RELEASE_SIGNING_OIDC_ISSUER to " + "https://github.com/login/oauth" in guide
    assert "OIDC token issuer is `https://oauth2.sigstore.dev/auth`" in guide
    assert "certificate issuer " + "https://github.com/login/oauth" in guide
    assert "ADAE_RELEASE_SIGNING_OIDC_ISSUER to " + "https://github.com/login/oauth" in guide
