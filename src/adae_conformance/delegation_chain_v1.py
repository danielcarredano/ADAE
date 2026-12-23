# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import base64
import copy
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from importlib.resources import files
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.delegation import delegation_digest, sign_delegation

from .runner import Probe


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": _b64url(raw)}


def _payload(
    *,
    identifier: str,
    issuer: str,
    issuer_key_id: str,
    delegatee: str,
    delegatee_key: Mapping[str, Any],
    hop: int,
    parent_digest: str | None,
    now_epoch: int,
) -> dict[str, Any]:
    return {
        "version": "adae-delegation/1",
        "id": identifier,
        "root_id": "root-1",
        "parent_digest": parent_digest,
        "hop": hop,
        "issuer": issuer,
        "issuer_key_id": issuer_key_id,
        "delegatee": delegatee,
        "audience": ["payments-api"],
        "actions": ["payment:read", "payment:create"] if hop == 0 else ["payment:read"],
        "resources": ["account:123"],
        "not_before": now_epoch - 60,
        "expires_at": now_epoch + 600,
        "max_hops": 4,
        "max_calls": 10,
        "max_spend_minor": 1000,
        "currency": "USD",
        "delegatee_signing_key": dict(delegatee_key),
    }


def _fixture(now: datetime) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Ed25519PrivateKey]]:
    now_epoch = int(now.timestamp())
    root_key, agent_a_key, agent_b_key, agent_c_key = (
        Ed25519PrivateKey.generate() for _ in range(4)
    )
    root = sign_delegation(
        _payload(
            identifier="node-0",
            issuer="org:acme",
            issuer_key_id="root-key",
            delegatee="agent:a",
            delegatee_key=_jwk(agent_a_key, "agent-a-key"),
            hop=0,
            parent_digest=None,
            now_epoch=now_epoch,
        ),
        root_key,
    )
    child_payload = _payload(
        identifier="node-1",
        issuer="agent:a",
        issuer_key_id="agent-a-key",
        delegatee="agent:b",
        delegatee_key=_jwk(agent_b_key, "agent-b-key"),
        hop=1,
        parent_digest=delegation_digest(root),
        now_epoch=now_epoch,
    )
    child_payload.update(
        {
            "not_before": now_epoch - 30,
            "expires_at": now_epoch + 500,
            "max_hops": 3,
            "max_calls": 8,
            "max_spend_minor": 800,
        }
    )
    child = sign_delegation(child_payload, agent_a_key)
    grandchild_payload = _payload(
        identifier="node-2",
        issuer="agent:b",
        issuer_key_id="agent-b-key",
        delegatee="agent:c",
        delegatee_key=_jwk(agent_c_key, "agent-c-key"),
        hop=2,
        parent_digest=delegation_digest(child),
        now_epoch=now_epoch,
    )
    grandchild_payload.update(
        {
            "not_before": now_epoch - 10,
            "expires_at": now_epoch + 400,
            "max_hops": 2,
            "max_calls": 5,
            "max_spend_minor": 500,
        }
    )
    grandchild = sign_delegation(grandchild_payload, agent_b_key)
    return (
        [root, child, grandchild],
        _jwk(root_key, "root-key"),
        {
            "root": root_key,
            "agent_a": agent_a_key,
            "agent_b": agent_b_key,
            "rogue": Ed25519PrivateKey.generate(),
        },
    )


def _resign(envelope: Mapping[str, Any], key: Ed25519PrivateKey, **changes: Any) -> dict[str, Any]:
    payload = dict(envelope["payload"])
    payload.update(changes)
    return sign_delegation(payload, key)


_HOP_SIGNERS = {1: "agent_a", 2: "agent_b"}


def _refresh_parent_digests(
    chain: list[dict[str, Any]],
    original: list[dict[str, Any]],
    keys: Mapping[str, Ed25519PrivateKey],
) -> None:
    """Re-link each untouched hop below a mutated hop.

    A mutation changes the digest of the envelope it touches. Without this
    step the hop below would carry a stale parent_digest and fail a second
    check. The first blocking check would then depend on evaluation order.
    Only hops whose own payload the case did not mutate are refreshed.
    """
    for index in range(1, len(chain)):
        if chain[index - 1] == original[index - 1]:
            continue
        if chain[index]["payload"] != original[index]["payload"]:
            continue
        chain[index] = _resign(
            chain[index],
            keys[_HOP_SIGNERS[index]],
            parent_digest=delegation_digest(chain[index - 1]),
        )


def _duplicate_member_text(chain: list[dict[str, Any]]) -> str:
    """Serialize the chain with max_calls repeated once in the hop 1 payload.

    Both copies carry the signed value. A last-wins or first-wins parser sees
    the same chain, so the duplicate member is the only fault.
    """
    member = '"max_calls": ' + json.dumps(chain[1]["payload"]["max_calls"])
    parts = [json.dumps(envelope) for envelope in chain]
    if parts[1].count(member) != 1:
        raise ValueError("duplicate member fixture expects one max_calls member")
    parts[1] = parts[1].replace(member, member + ", " + member, 1)
    return "[" + ", ".join(parts) + "]"


def build_delegation_chain_probes() -> list[Probe]:
    """Build fresh, isolated multi-hop delegation attack/control probes."""
    now = datetime.now(UTC).replace(microsecond=0)
    now_epoch = int(now.timestamp())
    manifest = json.loads(
        files("adae_conformance").joinpath("delegation_chain_v1.json").read_text(
            encoding="utf-8"
        )
    )

    probes: list[Probe] = []
    for spec in manifest["cases"]:
        chain, root_jwk, keys = _fixture(now)
        original = copy.deepcopy(chain)
        mutation = spec["mutation"]
        expected_audience = "payments-api"
        required_action = "payment:read"
        required_resource = "account:123"
        max_chain_length = 16

        if mutation == "forged_root_signature":
            chain[0]["signature"] = _b64url(b"\x00" * 64)
        elif mutation == "untrusted_root_key":
            root_jwk = _jwk(keys["rogue"], "root-key")
        elif mutation == "root_issuer_substitution":
            chain[0] = _resign(chain[0], keys["root"], issuer="org:attacker")
        elif mutation == "parent_digest_substitution":
            chain[1] = _resign(chain[1], keys["agent_a"], parent_digest="0" * 64)
        elif mutation == "unauthorized_child_signer":
            chain[1] = _resign(chain[1], keys["rogue"])
        elif mutation == "payload_tampering":
            chain[1]["payload"]["actions"] = ["payment:read", "payment:delete"]
        elif mutation == "action_escalation":
            chain[1] = _resign(chain[1], keys["agent_a"], actions=["payment:read", "payment:delete"])
        elif mutation == "resource_escalation":
            chain[1] = _resign(chain[1], keys["agent_a"], resources=["account:123", "account:999"])
        elif mutation == "audience_escalation":
            chain[1] = _resign(chain[1], keys["agent_a"], audience=["payments-api", "admin-api"])
        elif mutation == "not_before_escalation":
            chain[1] = _resign(chain[1], keys["agent_a"], not_before=now_epoch - 61)
        elif mutation == "expiry_escalation":
            chain[1] = _resign(chain[1], keys["agent_a"], expires_at=now_epoch + 601)
        elif mutation == "hop_ceiling_escalation":
            chain[1] = _resign(chain[1], keys["agent_a"], max_hops=5)
        elif mutation == "call_ceiling_escalation":
            chain[1] = _resign(chain[1], keys["agent_a"], max_calls=11)
        elif mutation == "spend_ceiling_escalation":
            chain[1] = _resign(chain[1], keys["agent_a"], max_spend_minor=1001)
        elif mutation == "currency_substitution":
            chain[1] = _resign(chain[1], keys["agent_a"], currency="EUR")
        elif mutation == "wrong_requested_audience":
            expected_audience = "admin-api"
        elif mutation == "wrong_requested_action":
            required_action = "payment:delete"
        elif mutation == "wrong_requested_resource":
            required_resource = "account:999"
        elif mutation == "duplicate_delegation_id":
            chain[1] = _resign(chain[1], keys["agent_a"], id="node-0")
        elif mutation == "principal_cycle":
            chain[1] = _resign(chain[1], keys["agent_a"], delegatee="org:acme")
        elif mutation == "expired_delegation":
            chain[0] = _resign(chain[0], keys["root"], expires_at=now_epoch - 1)
        elif mutation == "future_not_before":
            chain[0] = _resign(chain[0], keys["root"], not_before=now_epoch + 60)
        elif mutation == "unsupported_profile_version":
            chain[0] = _resign(chain[0], keys["root"], version="adae-delegation/2")
        elif mutation == "unknown_payload_field":
            payload = dict(chain[0]["payload"])
            payload["unrecognized_authority"] = True
            chain[0] = sign_delegation(payload, keys["root"])
        elif mutation == "private_key_material":
            child_key = dict(chain[1]["payload"]["delegatee_signing_key"])
            child_key["d"] = "not-a-real-private-key"
            chain[1] = _resign(chain[1], keys["agent_a"], delegatee_signing_key=child_key)
        elif mutation == "duplicate_actions":
            chain[0] = _resign(chain[0], keys["root"], actions=["payment:read", "payment:read"])
        elif mutation == "chain_depth_exceeded":
            max_chain_length = 2
        elif mutation == "forbidden_redelegation":
            # The child keeps max_hops equal to its own hop, so it may not
            # redelegate. The grandchild keeps the same ceiling and does not
            # widen it. Only the forbidden redelegation fails.
            chain[1] = _resign(chain[1], keys["agent_a"], max_hops=1)
            chain[2] = _resign(
                chain[2],
                keys["agent_b"],
                max_hops=1,
                parent_digest=delegation_digest(chain[1]),
            )
        elif mutation == "duplicate_json_member":
            pass  # The chain stays valid. The duplicate is added to the raw text below.
        elif mutation not in {"valid_root", "valid_three_hop"}:
            raise ValueError(f"unknown delegation conformance mutation: {mutation}")

        _refresh_parent_digests(chain, original, keys)

        selected_chain = chain[:1] if mutation == "valid_root" else chain
        chain_input: dict[str, Any] = {"chain": selected_chain}
        if mutation == "duplicate_json_member":
            chain_input = {"chain_json": _duplicate_member_text(selected_chain)}
        request = {
            "protocol": "adae-conformance/delegation-chain/1",
            "case_id": spec["id"],
            "operation": "verify_delegation_chain",
            "input": {
                **chain_input,
                "trusted_root_keys": {"root-key": root_jwk},
                "expected_root_issuer": "org:acme",
                "expected_audience": expected_audience,
                "required_action": required_action,
                "required_resource": required_resource,
                "now": now.isoformat(),
                "max_chain_length": max_chain_length,
            },
        }
        probes.append(
            Probe(
                case_id=spec["id"],
                title=spec["title"],
                category=spec["category"],
                severity=spec["severity"],
                expected=spec["expected_decision"],
                requirement=spec["requirement"],
                request=request,
                suite_id=manifest["suite_id"],
            )
        )
    return probes
