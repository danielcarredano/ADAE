#!/usr/bin/env python3
"""Generate a per-deployment Ed25519 key for the ADAE trust Worker.

The private output is PKCS#8 DER encoded as standard Base64 for the
ADAE_COORDINATOR_SIGNING_KEY_PKCS8_B64 Worker secret. It is never printed.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def write_exclusive(path: Path, content: bytes, mode: int) -> None:
    path = path.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(path, flags, mode)
    try:
        os.write(descriptor, content)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(path, mode)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-id", default=f"adae-cf-{secrets.token_hex(6)}")
    parser.add_argument("--private-pkcs8-b64-out", type=Path, required=True)
    parser.add_argument("--public-jwk-out", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", args.key_id):
        parser.error("--key-id must contain 1..128 safe identifier characters")
    if args.private_pkcs8_b64_out.resolve() == args.public_jwk_out.resolve():
        parser.error("private and public output paths must be different")
    key = Ed25519PrivateKey.generate()
    private_der = key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": b64url(public_raw),
        "kid": args.key_id,
        "alg": "EdDSA",
        "use": "sig",
    }
    private_path = args.private_pkcs8_b64_out.expanduser()
    public_path = args.public_jwk_out.expanduser()
    if private_path.exists() or public_path.exists():
        print("Refusing to overwrite an existing key file.", file=sys.stderr)
        return 2
    private_created = False
    try:
        write_exclusive(
            private_path,
            base64.b64encode(private_der) + b"\n",
            0o600,
        )
        private_created = True
        write_exclusive(
            public_path,
            (json.dumps(public_jwk, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            0o644,
        )
    except FileExistsError as exc:
        if private_created:
            private_path.unlink(missing_ok=True)
        print(f"Refusing to overwrite an existing key file: {exc.filename}", file=sys.stderr)
        return 2
    except Exception:
        if private_created:
            private_path.unlink(missing_ok=True)
        raise
    print(f"key_id: {args.key_id}")
    print(f"public_jwk: {args.public_jwk_out}")
    print(f"private_worker_secret_file: {args.private_pkcs8_b64_out} (mode 0600)")
    print("Private key material was not printed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
