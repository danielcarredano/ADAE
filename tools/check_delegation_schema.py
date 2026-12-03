"""Check schemas/delegation-envelope-v1.schema.json against the reference code.

Builds envelopes with ada_ledger.delegation.sign_delegation (the same shape the
test suite uses), then checks that:

* every envelope the reference verifier accepts is valid under the schema;
* structural mutations are rejected by BOTH the schema and the verifier.

Run: python tools/check_delegation_schema.py   (needs `jsonschema` installed)
Exit status is non-zero on any disagreement.
"""
from __future__ import annotations

import base64
import copy
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from jsonschema import Draft202012Validator

from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    sign_delegation,
    verify_delegation_chain,
)

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "delegation-envelope-v1.schema.json").read_text())
Draft202012Validator.check_schema(SCHEMA)
ENVELOPE = Draft202012Validator(SCHEMA)
CHAIN = Draft202012Validator({**SCHEMA, "$ref": "#/$defs/chain"})
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


def jwk(key, kid):
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}


def payload(child_jwk, issuer, issuer_kid, delegatee, hop, parent, **over):
    body = {
        "version": "adae-delegation/1", "id": f"node-{hop}", "root_id": "root-1",
        "parent_digest": parent, "hop": hop, "issuer": issuer, "issuer_key_id": issuer_kid,
        "delegatee": delegatee, "audience": ["payments-api"],
        "actions": ["payment:read", "payment:create"], "resources": ["account:123"],
        "not_before": int(NOW.timestamp()) - 100, "expires_at": 1796043600,
        "max_hops": 4, "max_calls": 10, "max_spend_minor": 1000, "currency": "USD",
        "delegatee_signing_key": child_jwk,
    }
    body.update(over)
    return body


def build_chain():
    keys = [Ed25519PrivateKey.generate() for _ in range(4)]
    root = sign_delegation(payload(jwk(keys[1], "a-key"), "org:acme", "root-key", "agent:a", 0, None), keys[0])
    child = sign_delegation(payload(jwk(keys[2], "b-key"), "agent:a", "a-key", "agent:b", 1,
                                    delegation_digest(root), actions=["payment:read"],
                                    max_calls=8, max_spend_minor=800), keys[1])
    grand = sign_delegation(payload(jwk(keys[3], "c-key"), "agent:b", "b-key", "agent:c", 2,
                                    delegation_digest(child), actions=["payment:read"],
                                    max_calls=5, max_spend_minor=500), keys[2])
    return [root, child, grand], jwk(keys[0], "root-key"), keys


def verifier_accepts(chain, root_jwk):
    try:
        verify_delegation_chain(chain, trusted_root_keys={"root-key": root_jwk},
                                expected_root_issuer="org:acme", expected_audience="payments-api",
                                required_action="payment:read", required_resource="account:123", now=NOW)
        return True
    except DelegationChainError:
        return False


def main() -> int:
    failures = []
    chain, root_jwk, keys = build_chain()
    if not verifier_accepts(chain, root_jwk):
        failures.append("reference verifier rejected the baseline chain")
    for i, env in enumerate(chain):
        errors = list(ENVELOPE.iter_errors(env))
        if errors:
            failures.append(f"schema rejected valid envelope {i}: {errors[0].message}")
    if list(CHAIN.iter_errors(chain)):
        failures.append("schema rejected the valid chain")

    # Structural mutations of the root payload, re-signed so only structure is wrong.
    mutations = {
        "unknown field": lambda p: p.update(extra=1),
        "missing field": lambda p: p.pop("currency"),
        "wrong version": lambda p: p.update(version="adae-delegation/2"),
        "empty id": lambda p: p.update(id=""),
        "lowercase currency": lambda p: p.update(currency="usd"),
        "bool integer": lambda p: p.update(max_calls=True),
        "float integer": lambda p: p.update(max_calls=1.5),
        "negative integer": lambda p: p.update(max_calls=-1),
        "empty actions": lambda p: p.update(actions=[]),
        "duplicate actions": lambda p: p.update(actions=["payment:read", "payment:read"]),
        "jwk with alg": lambda p: p["delegatee_signing_key"].update(alg="EdDSA"),
        "jwk with d": lambda p: p["delegatee_signing_key"].update(d="AAAA"),
        "jwk wrong curve": lambda p: p["delegatee_signing_key"].update(crv="X25519"),
        "jwk short x": lambda p: p["delegatee_signing_key"].update(x="AAAA"),
    }
    for name, mutate in mutations.items():
        p = copy.deepcopy(chain[0]["payload"])
        mutate(p)
        env = sign_delegation(p, keys[0])
        schema_ok = not list(ENVELOPE.iter_errors(env))
        verify_ok = verifier_accepts([env], root_jwk)
        if schema_ok or verify_ok:
            failures.append(f"mutation '{name}': schema_ok={schema_ok} verifier_ok={verify_ok}")

    padded = copy.deepcopy(chain[0])
    padded["signature"] += "=="
    if not list(ENVELOPE.iter_errors(padded)) or verifier_accepts([padded], root_jwk):
        failures.append("padded signature accepted")
    extra = copy.deepcopy(chain[0])
    extra["alg"] = "EdDSA"
    if not list(ENVELOPE.iter_errors(extra)) or verifier_accepts([extra], root_jwk):
        failures.append("envelope with extra member accepted")

    for line in failures:
        print("FAIL:", line)
    print(f"checked {len(chain)} valid envelopes and {len(mutations) + 2} invalid ones; "
          f"{len(failures)} disagreement(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
