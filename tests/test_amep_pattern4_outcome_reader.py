# SPDX-License-Identifier: Apache-2.0
"""Unit tests for tools/amep_pattern4/outcome_reader.py on synthetic packets."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "amep_pattern4"))

from outcome_reader import (
    NO_CLAIM,
    NO_EFFECT,
    object_digest,
    read_outcome,
    signing_input,
)

HOST, SVC, HOST_OBS = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()


def _x(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


KEYS = {
    "host": {"kid": "host", "alg": "Ed25519", "x": _x(HOST), "roles": ["host"], "operator": "op:host"},
    "host-obs": {"kid": "host-obs", "alg": "Ed25519", "x": _x(HOST_OBS), "roles": ["observer"], "operator": "op:host"},
    "svc": {"kid": "svc", "alg": "Ed25519", "x": _x(SVC), "roles": ["observer"], "operator": "op:svc"},
}


def _sign(obj: dict, kid: str, key: Ed25519PrivateKey) -> dict:
    obj = dict(obj, proof={"kid": kid, "alg": "Ed25519", "v": 2, "sig": ""})
    obj["proof"]["sig"] = key.sign(signing_input(obj)).hex()
    return obj


def _packet(*, kid="svc", key=SVC, digest=None, receipt=False, disposition="not_executed") -> dict:
    inv = _sign({"id": "i-1", "kind": "invocation", "t": "2026-12-22T10:00:00Z"}, "host", HOST)
    stmt = _sign(
        {
            "id": "s-svc",
            "kind": "call_statement",
            "invocation": "i-1",
            "disposition": disposition,
            "effect_count": 0,
            "invocation_digest": digest or object_digest(inv),
        },
        kid,
        key,
    )
    packet = {"invocations": [inv], "call_statements": [stmt]}
    if receipt:
        packet["effects"] = [{"id": "e-1", "kind": "effect", "invocation": "i-1"}]
    return packet


def test_valid_not_executed_reads_no_effect():
    assert read_outcome(_packet(), KEYS, "i-1") == {
        "adae": NO_EFFECT,
        "record": "s-svc",
        "why": "not_executed signed by svc under op:svc and bound to the signed call. No receipt.",
    }


@pytest.mark.parametrize(
    "packet, check",
    [
        (_packet(disposition="outcome_unknown"), "check 1"),
        (_packet(kid="host-obs", key=HOST_OBS), "check 2"),
        (_packet(digest="0" * 64), "check 4"),
        (_packet(receipt=True), "check 5"),
    ],
)
def test_each_failed_check_reads_no_claim(packet, check):
    reading = read_outcome(packet, KEYS, "i-1")
    assert reading["adae"] == NO_CLAIM and check in reading["why"]


def test_tampered_statement_fails_signature():
    packet = _packet()
    packet["call_statements"][0]["effect_count"] = 1
    reading = read_outcome(packet, KEYS, "i-1")
    assert reading["adae"] == NO_CLAIM and "check 3" in reading["why"]


def test_observed_by_does_not_choose_the_key():
    packet = _packet(kid="host-obs", key=HOST_OBS)
    stmt = packet["call_statements"][0]
    stmt.pop("proof")
    stmt["observed_by"] = "svc.example"
    packet["call_statements"][0] = _sign(stmt, "host-obs", HOST_OBS)
    assert read_outcome(packet, KEYS, "i-1")["adae"] == NO_CLAIM


def test_missing_record_is_never_no_effect():
    packet = _packet()
    packet["call_statements"] = []
    assert read_outcome(copy.deepcopy(packet), KEYS, "i-1")["adae"] == NO_CLAIM
