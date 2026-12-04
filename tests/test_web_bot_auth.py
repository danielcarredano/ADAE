import base64
from datetime import UTC, datetime, timedelta

import pytest
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from http_message_signatures import HTTPMessageSigner, algorithms

from ada_ledger.http_signatures import HttpSignatureError, verify_http_message
from ada_ledger.trust import jwk_thumbprint
from ada_ledger.web_bot_auth import sign_web_bot_request, verify_web_bot_request

AGENT = "https://bot.example.org/jwks"
TARGET = "https://origin.example.org/page"


def public_jwk(key):
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(key.public_key().public_bytes_raw()).decode().rstrip("="),
    }


@pytest.fixture
def signed():
    key = Ed25519PrivateKey.generate()
    request = requests.Request("GET", TARGET).prepare()
    sign_web_bot_request(request, agent_url=AGENT, private_key=key)
    return request, public_jwk(key), key


def test_web_bot_signature_round_trip_does_not_authorize_an_adae_action(signed):
    request, jwk, key = signed
    assert request.headers["Signature-Agent"] == f'sig1="{AGENT}"'
    identity = verify_web_bot_request(request, expected_agent_url=AGENT, trusted_public_jwks=[jwk])
    assert identity.agent_url == AGENT
    assert identity.key_id == jwk_thumbprint(jwk)
    assert identity.expires - identity.created == 120
    with pytest.raises(HttpSignatureError):
        verify_http_message(request, body=b"", public_keys={identity.key_id: key.public_key()})


@pytest.mark.parametrize("change", ["method", "target", "agent", "untrusted key", "other directory"])
def test_web_bot_rejects_changed_request_or_mismatched_key_binding(signed, change):
    request, jwk, _key = signed
    expected_agent = AGENT
    if change == "method":
        request.method = "HEAD"
    elif change == "target":
        request.url = TARGET + "?changed=true"
    elif change == "agent":
        request.headers["Signature-Agent"] = 'sig1="https://other.example.org/jwks"'
    elif change == "untrusted key":
        jwk = public_jwk(Ed25519PrivateKey.generate())
    else:
        expected_agent = "https://other.example.org/jwks"
    with pytest.raises(HttpSignatureError):
        verify_web_bot_request(request, expected_agent_url=expected_agent, trusted_public_jwks=[jwk])


@pytest.mark.parametrize("case", ["legacy", "other label", "no authority", "expired", "no expiration"])
def test_independent_signing_inputs_enforce_web_bot_profile(case):
    key = Ed25519PrivateKey.generate()
    jwk = public_jwk(key)
    agent_header = f'"{AGENT}"' if case == "legacy" else f'other="{AGENT}", sig1="{AGENT}"'
    request = requests.Request("GET", TARGET, headers={"Signature-Agent": agent_header}).prepare()
    agent_component = {
        "legacy": "signature-agent",
        "other label": '"signature-agent";key="other"',
    }.get(case, '"signature-agent";key="sig1"')
    signer = HTTPMessageSigner(signature_algorithm=algorithms.ED25519)
    now = datetime.now(UTC)
    created = now - timedelta(minutes=5) if case == "expired" else now
    prepared = signer.prepare(
        request,
        key_id=jwk_thumbprint(jwk),
        created=created,
        expires=None if case == "no expiration" else created + timedelta(minutes=2),
        covered_component_ids=("@method" if case == "no authority" else "@authority", agent_component),
        tag="web-bot-auth",
        label="sig1",
    )
    signer.apply(request, prepared, key.sign(prepared.signature_base))
    with pytest.raises(HttpSignatureError):
        verify_web_bot_request(request, expected_agent_url=AGENT, trusted_public_jwks=[jwk])
    if case == "legacy":
        assert verify_web_bot_request(
            request, expected_agent_url=AGENT, trusted_public_jwks=[jwk], allow_legacy_signature_agent=True
        ).key_id == jwk_thumbprint(jwk)
