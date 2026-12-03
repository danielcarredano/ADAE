from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from register_cloudflare_revocation_consumer import read_public_jwk


def test_public_jwk_reader_accepts_only_a_matching_public_ed25519_key(tmp_path: Path):
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "kid": "consumer-key-1",
        "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    }
    path = tmp_path / "public.jwk.json"
    path.write_text(json.dumps(jwk), encoding="utf-8")

    assert read_public_jwk(path, "consumer-key-1") == jwk


@pytest.mark.parametrize("document", ["[]", "null", '"not-an-object"', "17"])
def test_public_jwk_reader_rejects_non_object_json(tmp_path: Path, document: str):
    path = tmp_path / "public.jwk.json"
    path.write_text(document, encoding="utf-8")

    with pytest.raises(TypeError, match="must be an object"):
        read_public_jwk(path, "consumer-key-1")


def test_public_jwk_reader_rejects_private_or_mismatched_key(tmp_path: Path):
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "kid": "another-key",
        "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "d": "private-material-must-not-be-accepted",
    }
    path = tmp_path / "public.jwk.json"
    path.write_text(json.dumps(jwk), encoding="utf-8")

    with pytest.raises(ValueError, match="public-only Ed25519"):
        read_public_jwk(path, "consumer-key-1")
