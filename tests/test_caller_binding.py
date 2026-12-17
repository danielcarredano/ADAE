from __future__ import annotations

import base64
import copy
import threading
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import ada_ledger
from ada_ledger.caller_binding import (
    CALLER_BINDING_ACTION_MISMATCH,
    CALLER_BINDING_AUDIENCE_MISMATCH,
    CALLER_BINDING_CHAIN_INVALID,
    CALLER_BINDING_CHAIN_MISMATCH,
    CALLER_BINDING_EXPIRED,
    CALLER_BINDING_KEY_MISMATCH,
    CALLER_BINDING_LIFETIME_TOO_LONG,
    CALLER_BINDING_MALFORMED,
    CALLER_BINDING_NONCE_MISMATCH,
    CALLER_BINDING_NOT_YET_VALID,
    CALLER_BINDING_PROFILE,
    CALLER_BINDING_REPLAYED,
    CALLER_BINDING_SIGNATURE_INVALID,
    CallerBindingError,
    InMemoryNonceReplayGuard,
    VerifiedCallerBinding,
    create_caller_binding_proof,
    issue_caller_challenge,
    verify_caller_binding,
)
from ada_ledger.delegation import (
    delegation_digest,
    sign_delegation,
    verify_delegation_chain,
)
from ada_ledger.signing import LocalEd25519Signer

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
EXP = 1796043600
AUDIENCE = "payments-api"
ACTION = "payment:read"
RESOURCE = "account:123"


def jwk(key, kid):
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}


def payload(key, issuer, issuer_kid, delegatee, hop, parent_digest, actions=None, calls=10, spend=1000):
    return {
        "version": "adae-delegation/1", "id": f"node-{hop}", "root_id": "root-1",
        "parent_digest": parent_digest, "hop": hop, "issuer": issuer,
        "issuer_key_id": issuer_kid, "delegatee": delegatee, "audience": [AUDIENCE],
        "actions": actions or ["payment:read", "payment:create"], "resources": [RESOURCE],
        "not_before": int(NOW.timestamp()) - 100, "expires_at": EXP, "max_hops": 4,
        "max_calls": calls, "max_spend_minor": spend, "currency": "USD", "delegatee_signing_key": key,
    }


@pytest.fixture
def world():
    root_key, a_key, b_key = (Ed25519PrivateKey.generate() for _ in range(3))
    root = sign_delegation(payload(jwk(a_key, "a-key"), "org:acme", "root-key", "agent:a", 0, None), root_key)
    child = sign_delegation(
        payload(jwk(b_key, "b-key"), "agent:a", "a-key", "agent:b", 1, delegation_digest(root),
                actions=["payment:read"], calls=8, spend=800), a_key)
    return {"chain": [root, child], "root_jwk": jwk(root_key, "root-key"), "a_key": a_key, "b_key": b_key}


def challenge(now=NOW, **kwargs):
    return issue_caller_challenge(audience=kwargs.pop("audience", AUDIENCE),
                                  action=kwargs.pop("action", ACTION), now=now, **kwargs)


def verify(world, proof, nonce, chain=None, **kwargs):
    return verify_caller_binding(
        world["chain"] if chain is None else chain, proof, expected_nonce=nonce,
        audience=kwargs.pop("audience", AUDIENCE), action=kwargs.pop("action", ACTION),
        trusted_root_keys={"root-key": world["root_jwk"]}, expected_root_issuer="org:acme",
        required_resource=RESOURCE, now=kwargs.pop("now", NOW), **kwargs)


def expect(code, fn, *args, **kwargs):
    with pytest.raises(CallerBindingError) as info:
        fn(*args, **kwargs)
    assert info.value.code == code
    return info.value


def test_valid_proof_binds_caller_to_final_delegatee(world):
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    result = verify(world, proof, ch["nonce"])
    assert isinstance(result, VerifiedCallerBinding)
    assert result.delegation_ids == ("node-0", "node-1")
    assert result.delegatee == "agent:b"
    assert result.delegatee_key_id == "b-key"
    assert result.chain_digest == delegation_digest(world["chain"][-1])
    assert (result.audience, result.action) == (AUDIENCE, ACTION)
    assert result.expires_at - result.issued_at == 60
    assert result.evidence()["profile"] == CALLER_BINDING_PROFILE
    assert "nonce" not in result.evidence()


def test_signer_protocol_objects_can_sign(world):
    signer = LocalEd25519Signer("b-key", world["b_key"])
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=signer)
    assert verify(world, proof, ch["nonce"]).delegatee == "agent:b"


def test_proof_signed_with_wrong_key_is_rejected(world):
    ch = challenge()
    for key in (Ed25519PrivateKey.generate(), world["a_key"]):
        proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=key)
        expect(CALLER_BINDING_SIGNATURE_INVALID, verify, world, proof, ch["nonce"])


def test_proof_naming_another_key_id_is_rejected(world):
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    proof["payload"]["delegatee_key_id"] = "a-key"
    expect(CALLER_BINDING_KEY_MISMATCH, verify, world, proof, ch["nonce"])


def test_nonce_mismatch_is_rejected(world):
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    expect(CALLER_BINDING_NONCE_MISMATCH, verify, world, proof, challenge()["nonce"])


def test_replayed_nonce_is_rejected_by_guard(world):
    guard = InMemoryNonceReplayGuard()
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    verify(world, proof, ch["nonce"], replay_guard=guard)
    expect(CALLER_BINDING_REPLAYED, verify, world, proof, ch["nonce"], replay_guard=guard)


def test_failed_verification_does_not_consume_the_nonce(world):
    guard = InMemoryNonceReplayGuard()
    ch = challenge()
    bad = create_caller_binding_proof(ch, chain=world["chain"], private_key=Ed25519PrivateKey.generate())
    expect(CALLER_BINDING_SIGNATURE_INVALID, verify, world, bad, ch["nonce"], replay_guard=guard)
    assert len(guard) == 0
    good = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    verify(world, good, ch["nonce"], replay_guard=guard)


def test_wrong_audience_is_rejected(world):
    ch = challenge(audience="other-api")
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    expect(CALLER_BINDING_AUDIENCE_MISMATCH, verify, world, proof, ch["nonce"])


def test_wrong_action_is_rejected(world):
    ch = challenge(action="payment:create")
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    expect(CALLER_BINDING_ACTION_MISMATCH, verify, world, proof, ch["nonce"])


def test_expired_proof_is_rejected_after_skew(world):
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    verify(world, proof, ch["nonce"], now=NOW + timedelta(seconds=60 + 29))
    expect(CALLER_BINDING_EXPIRED, verify, world, proof, ch["nonce"], now=NOW + timedelta(seconds=60 + 30))
    expect(CALLER_BINDING_EXPIRED, verify, world, proof, ch["nonce"],
           now=NOW + timedelta(seconds=61), max_clock_skew_seconds=0)


def test_future_proof_is_rejected_beyond_skew(world):
    ch = challenge(now=NOW + timedelta(seconds=31))
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    expect(CALLER_BINDING_NOT_YET_VALID, verify, world, proof, ch["nonce"])
    ch = challenge(now=NOW + timedelta(seconds=30))
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    verify(world, proof, ch["nonce"])


def test_overlong_proof_lifetime_is_rejected(world):
    ch = challenge(ttl_seconds=300)
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    expect(CALLER_BINDING_LIFETIME_TOO_LONG, verify, world, proof, ch["nonce"], max_lifetime_seconds=120)


def test_tampered_chain_is_rejected_even_with_valid_proof(world):
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    tampered = copy.deepcopy(world["chain"])
    tampered[1]["payload"]["actions"] = ["payment:read", "payment:create"]
    expect(CALLER_BINDING_CHAIN_INVALID, verify, world, proof, ch["nonce"], chain=tampered)


def test_chain_from_untrusted_root_is_rejected(world):
    rogue_root, rogue_b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    forged = [sign_delegation(
        payload(jwk(rogue_b, "b-key"), "org:acme", "root-key", "agent:b", 0, None), rogue_root)]
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=forged, private_key=rogue_b)
    expect(CALLER_BINDING_CHAIN_INVALID, verify, world, proof, ch["nonce"], chain=forged)


def test_chain_not_authorizing_the_action_is_rejected(world):
    ch = challenge(action="payment:create")
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    expect(CALLER_BINDING_CHAIN_INVALID, verify, world, proof, ch["nonce"], action="payment:create")


def test_proof_cannot_move_to_a_prefix_of_the_chain(world):
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    expect(CALLER_BINDING_CHAIN_MISMATCH, verify, world, proof, ch["nonce"], chain=world["chain"][:1])


def test_proof_cannot_move_to_a_sibling_chain_with_the_same_key(world):
    sibling = sign_delegation(
        payload(jwk(world["b_key"], "b-key"), "agent:a", "a-key", "agent:b", 1,
                delegation_digest(world["chain"][0]), actions=["payment:read"], calls=1, spend=1),
        world["a_key"])
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    expect(CALLER_BINDING_CHAIN_MISMATCH, verify, world, proof, ch["nonce"], chain=[world["chain"][0], sibling])


@pytest.mark.parametrize("mutate", [
    lambda p: "not a proof",
    lambda p: None,
    lambda p: {"payload": p["payload"]},
    lambda p: {**p, "alg": "none"},
    lambda p: {"payload": {**p["payload"], "extra": 1}, "signature": p["signature"]},
    lambda p: {"payload": {k: v for k, v in p["payload"].items() if k != "exp"}, "signature": p["signature"]},
    lambda p: {"payload": {**p["payload"], "profile": "adae-caller-binding/2"}, "signature": p["signature"]},
    lambda p: {"payload": {**p["payload"], "nonce": "short"}, "signature": p["signature"]},
    lambda p: {"payload": {**p["payload"], "iat": True}, "signature": p["signature"]},
    lambda p: {"payload": {**p["payload"], "exp": "9999999999"}, "signature": p["signature"]},
    lambda p: {"payload": {**p["payload"], "aud": ""}, "signature": p["signature"]},
    lambda p: {"payload": {**p["payload"], "chain_digest": "ab"}, "signature": p["signature"]},
    lambda p: {"payload": p["payload"], "signature": p["signature"] + "="},
    lambda p: {"payload": p["payload"], "signature": p["signature"][:-2]},
    lambda p: {"payload": p["payload"], "signature": "!" * 86},
    lambda p: {"payload": p["payload"], "signature": 12345},
])
def test_malformed_proof_is_rejected(world, mutate):
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    expect(CALLER_BINDING_MALFORMED, verify, world, mutate(proof), ch["nonce"])


def test_payload_tampering_breaks_the_signature(world):
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    proof["payload"]["exp"] += 1
    expect(CALLER_BINDING_SIGNATURE_INVALID, verify, world, proof, ch["nonce"])


def test_verifier_configuration_errors_are_value_errors(world):
    ch = challenge()
    proof = create_caller_binding_proof(ch, chain=world["chain"], private_key=world["b_key"])
    with pytest.raises(ValueError):
        verify(world, proof, "")
    with pytest.raises(ValueError):
        verify(world, proof, ch["nonce"], max_clock_skew_seconds=10_000)
    with pytest.raises(ValueError):
        verify(world, proof, ch["nonce"], now=datetime(2026, 11, 30, 12, 0))
    with pytest.raises(ValueError):
        issue_caller_challenge(audience=AUDIENCE, action=ACTION, ttl_seconds=0)
    with pytest.raises(ValueError):
        issue_caller_challenge(audience=AUDIENCE, action=ACTION, nonce="bad nonce")


def test_challenges_have_fresh_nonces_and_short_expiry():
    a, b = challenge(), challenge()
    assert a["nonce"] != b["nonce"]
    assert set(a) == {"profile", "nonce", "aud", "action", "iat", "exp"}
    assert a["exp"] - a["iat"] == 60
    assert a["iat"] == int(NOW.timestamp())


def test_in_memory_guard_prunes_expired_and_fails_closed_when_full():
    guard = InMemoryNonceReplayGuard(max_entries=2)
    assert guard.consume("n1", expires_at=100, now=50)
    assert guard.consume("n2", expires_at=200, now=50)
    assert not guard.consume("n3", expires_at=300, now=60)
    assert guard.consume("n3", expires_at=300, now=150)
    assert not guard.consume("n2", expires_at=200, now=150)


def test_in_memory_guard_accepts_each_nonce_once_across_threads():
    guard = InMemoryNonceReplayGuard()
    results = []
    lock = threading.Lock()

    def worker():
        ok = guard.consume("same", expires_at=10**9, now=0)
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count(True) == 1


def test_existing_chain_verification_is_unchanged(world):
    assert verify_delegation_chain(
        world["chain"], trusted_root_keys={"root-key": world["root_jwk"]}, expected_root_issuer="org:acme",
        expected_audience=AUDIENCE, required_action=ACTION, required_resource=RESOURCE,
        now=NOW) == ("node-0", "node-1")


def test_public_exports():
    for name in ("CALLER_BINDING_PROFILE", "CallerBindingError", "InMemoryNonceReplayGuard",
                 "VerifiedCallerBinding", "create_caller_binding_proof", "issue_caller_challenge",
                 "verify_caller_binding"):
        assert name in ada_ledger.__all__
        assert hasattr(ada_ledger, name)
