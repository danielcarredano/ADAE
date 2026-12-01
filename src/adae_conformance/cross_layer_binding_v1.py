# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.delegation import sign_delegation
from .runner import Probe


PEER = "spiffe://example.org/ns/prod/gateway"
APP_PRINCIPAL = "agent:payments"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": _b64url(raw)}


def _fixture(now: datetime) -> tuple[dict[str, Any], dict[str, Any], Ed25519PrivateKey]:
    root_key = Ed25519PrivateKey.generate()
    agent_key = Ed25519PrivateKey.generate()
    now_epoch = int(now.timestamp())
    envelope = sign_delegation(
        {
            "version": "adae-delegation/1",
            "id": "root-node",
            "root_id": "root-1",
            "parent_digest": None,
            "hop": 0,
            "issuer": "org:acme",
            "issuer_key_id": "root-key",
            "delegatee": APP_PRINCIPAL,
            "audience": ["payments-api"],
            "actions": ["payment:read"],
            "resources": ["account:123"],
            "not_before": now_epoch - 60,
            "expires_at": now_epoch + 600,
            "max_hops": 2,
            "max_calls": 5,
            "max_spend_minor": 1000,
            "currency": "USD",
            "delegatee_signing_key": _jwk(agent_key, "agent-key"),
        },
        root_key,
    )
    svid = {
        "subject": PEER,
        "audience": ["adae-gateway"],
        "expires_at": (now + timedelta(minutes=5)).isoformat(),
        "key_id": "gateway-key",
        "algorithm": "EdDSA",
        "jwt_id": "svid-test-1",
    }
    inputs = {
        "transport_peer_spiffe_id": PEER,
        "transport_connection_id": "tls-conn-test-1",
        "verified_svid": svid,
        "expected_svid_audience": "adae-gateway",
        "delegation_chain": [envelope],
        "trusted_root_keys": {"root-key": _jwk(root_key, "root-key")},
        "expected_root_issuer": "org:acme",
        "application_audience": "payments-api",
        "action": "payment:read",
        "resource": "account:123",
        "relay_policy": {PEER: [APP_PRINCIPAL]},
        "relay_policy_id": "relay-policy-test",
        "relay_policy_version": "1",
        "now": now.isoformat(),
    }
    return inputs, svid, root_key


def build_cross_layer_binding_probes() -> list[Probe]:
    """Build isolated cross-layer identity and relay-policy probes."""
    now = datetime.now(UTC).replace(microsecond=0)
    manifest = json.loads(
        files("adae_conformance").joinpath("cross_layer_binding_v1.json").read_text(
            encoding="utf-8"
        )
    )
    probes: list[Probe] = []
    for spec in manifest["cases"]:
        inputs, svid, root_key = _fixture(now)
        mutation = spec["mutation"]
        if mutation == "svid_subject_mismatch":
            svid["subject"] = "spiffe://example.org/ns/prod/other"
        elif mutation == "invalid_transport_peer":
            inputs["transport_peer_spiffe_id"] = "https://example.org/not-spiffe"
        elif mutation == "expired_svid":
            svid["expires_at"] = now.isoformat()
        elif mutation == "wrong_svid_audience":
            inputs["expected_svid_audience"] = "other-transport-service"
        elif mutation == "missing_relay_policy":
            inputs["relay_policy"] = {}
        elif mutation == "unapproved_application_principal":
            inputs["relay_policy"] = {PEER: ["agent:other"]}
        elif mutation == "string_policy_principals":
            inputs["relay_policy"] = {PEER: APP_PRINCIPAL}
        elif mutation == "empty_connection_id":
            inputs["transport_connection_id"] = ""
        elif mutation == "invalid_relay_policy":
            inputs["relay_policy"] = None
        elif mutation == "wrong_root_issuer":
            inputs["expected_root_issuer"] = "org:other"
        elif mutation == "wrong_application_audience":
            inputs["application_audience"] = "admin-api"
        elif mutation == "wrong_action":
            inputs["action"] = "payment:delete"
        elif mutation == "wrong_resource":
            inputs["resource"] = "account:999"
        elif mutation == "tampered_delegation_signature":
            inputs["delegation_chain"][0]["payload"]["actions"] = ["payment:delete"]
        elif mutation == "naive_clock":
            inputs["now"] = now.replace(tzinfo=None).isoformat()
        elif mutation == "invalid_policy_principal":
            inputs["relay_policy"] = {PEER: [APP_PRINCIPAL, 7]}
        elif mutation != "valid_binding":
            raise ValueError(f"unknown cross-layer binding mutation: {mutation}")

        # The test-only verified-SVID envelope is data for a target adapter;
        # the adapter must construct its VerifiedSpiffeJwtSvid from its own
        # trusted upstream-verification boundary.
        request = {
            "protocol": "adae-conformance/cross-layer-binding/1",
            "case_id": spec["id"],
            "operation": "verify_cross_layer_binding",
            "input": inputs,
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
