# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .runner import Probe


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _public_jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "alg": "EdDSA",
        "use": "sig",
        "x": _b64url(raw),
    }


class _Signer:
    def __init__(self, key: Ed25519PrivateKey, kid: str) -> None:
        self._key = key
        self.kid = kid

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)


def _signed_jws(
    key: Ed25519PrivateKey,
    header: dict[str, Any],
    payload: dict[str, Any],
) -> str:
    head = _b64url(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
    body = _b64url(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode("ascii")
    return f"{head}.{body}.{_b64url(key.sign(signing_input))}"


def _ack_fixture(now: datetime) -> tuple[dict[str, Any], Ed25519PrivateKey]:
    key = Ed25519PrivateKey.generate()
    kid = "consumer-key-1"
    digest = hashlib.sha256(b"adae-revocation-event-fixture").hexdigest()
    issued = int(now.timestamp())
    payload: dict[str, Any] = {
        "profile": "adae-revocation-ack/1",
        "tenant_id": "tenant-1",
        "consumer_id": "consumer-a",
        "event_digest": digest,
        "consumer_epoch": 7,
        "issued_at": issued,
        "jti": "acknowledgement-id-0001",
    }
    header: dict[str, Any] = {
        "alg": "EdDSA",
        "kid": kid,
        "typ": "adae-revocation-ack+jws",
    }
    token = _signed_jws(key, header, payload)
    values = {
        "compact_jws": token,
        "trusted_consumer_keys": {kid: _public_jwk(key, kid)},
        "expected_tenant_id": "tenant-1",
        "expected_consumer_id": "consumer-a",
        "expected_event_digest": digest,
        "expected_consumer_epoch": 7,
        "now": now.isoformat(),
    }
    return values, key


def _freshness_fixture(now: datetime) -> dict[str, Any]:
    return {
        "tenant_id": "tenant-1",
        "consumer_id": "consumer-a",
        "current_epoch": 7,
        "acknowledged_epoch": 7,
        "latest_event_digest": hashlib.sha256(b"head").hexdigest(),
        "checked_at": (now - timedelta(seconds=1)).isoformat(),
        "history_integrity_ok": True,
        "pending_epoch": None,
        "last_ack_received_at": (now - timedelta(seconds=1)).isoformat(),
        "now": now.isoformat(),
    }


def build_revocation_freshness_probes() -> list[Probe]:
    """Build fresh signed acknowledgement and revocation-watermark probes."""
    now = datetime.now(UTC).replace(microsecond=0)
    manifest = json.loads(
        files("adae_conformance").joinpath("revocation_freshness_v1.json").read_text(
            encoding="utf-8"
        )
    )
    probes: list[Probe] = []
    for spec in manifest["cases"]:
        values, key = _ack_fixture(now)
        mutation = spec["mutation"]
        operation = "verify_revocation_ack"
        if mutation == "valid_ack":
            pass  # The freshly signed fixture is the positive acknowledgement control.
        elif mutation == "forged_signature":
            head, body, signature = values["compact_jws"].split(".")
            raw = bytearray(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)))
            raw[0] ^= 1
            values["compact_jws"] = f"{head}.{body}.{_b64url(bytes(raw))}"
        elif mutation == "untrusted_key":
            values["trusted_consumer_keys"] = {}
        elif mutation == "wrong_algorithm":
            header = {"alg": "HS256", "kid": "consumer-key-1", "typ": "adae-revocation-ack+jws"}
            payload = _payload_from(values)
            values["compact_jws"] = _signed_jws(key, header, payload)
        elif mutation == "wrong_type":
            header = {"alg": "EdDSA", "kid": "consumer-key-1", "typ": "JWT"}
            values["compact_jws"] = _signed_jws(key, header, _payload_from(values))
        elif mutation == "extra_header_field":
            header = {"alg": "EdDSA", "kid": "consumer-key-1", "typ": "adae-revocation-ack+jws", "crit": ["test"]}
            values["compact_jws"] = _signed_jws(key, header, _payload_from(values))
        elif mutation in {"tenant_substitution", "consumer_substitution", "event_digest_substitution", "epoch_substitution", "future_issued_at", "expired_ack", "negative_issued_at", "short_jti", "extra_payload_field", "missing_payload_field"}:
            payload = _payload_from(values)
            if mutation == "tenant_substitution":
                payload["tenant_id"] = "tenant-other"
            elif mutation == "consumer_substitution":
                payload["consumer_id"] = "consumer-other"
            elif mutation == "event_digest_substitution":
                payload["event_digest"] = "f" * 64
            elif mutation == "epoch_substitution":
                payload["consumer_epoch"] = 8
            elif mutation == "future_issued_at":
                payload["issued_at"] = int((now + timedelta(seconds=120)).timestamp())
            elif mutation == "expired_ack":
                payload["issued_at"] = int((now - timedelta(seconds=600)).timestamp())
            elif mutation == "negative_issued_at":
                payload["issued_at"] = -1
            elif mutation == "short_jti":
                payload["jti"] = "short"
            elif mutation == "extra_payload_field":
                payload["unexpected"] = "not-allowed"
            elif mutation == "missing_payload_field":
                payload.pop("consumer_epoch")
            values["compact_jws"] = _signed_jws(
                key,
                {"alg": "EdDSA", "kid": "consumer-key-1", "typ": "adae-revocation-ack+jws"},
                payload,
            )
        elif mutation == "short_signature":
            head, body, _ = values["compact_jws"].split(".")
            values["compact_jws"] = f"{head}.{body}.AA"
        elif mutation == "trusted_jwk_kid_mismatch":
            values["trusted_consumer_keys"]["consumer-key-1"]["kid"] = "other-key"
        elif mutation == "trusted_jwk_algorithm_mismatch":
            values["trusted_consumer_keys"]["consumer-key-1"]["alg"] = "RS256"
        elif mutation == "invalid_expected_digest":
            payload = _payload_from(values)
            payload["event_digest"] = "bad"
            values["expected_event_digest"] = "bad"
            values["compact_jws"] = _signed_jws(
                key,
                {"alg": "EdDSA", "kid": "consumer-key-1", "typ": "adae-revocation-ack+jws"},
                payload,
            )
        elif mutation == "malformed_compact_jws":
            values["compact_jws"] = "not-a-compact-jws"
        elif mutation == "missing_kid":
            values["compact_jws"] = _signed_jws(
                key,
                {"alg": "EdDSA", "typ": "adae-revocation-ack+jws"},
                _payload_from(values),
            )
        elif mutation == "fresh_nonempty":
            operation = "assert_revocation_freshness"
            values = _freshness_fixture(now)
        elif mutation == "fresh_empty":
            operation = "assert_revocation_freshness"
            values = _freshness_fixture(now)
            values.update({
                "current_epoch": 0,
                "acknowledged_epoch": 0,
                "latest_event_digest": None,
                "last_ack_received_at": None,
            })
        elif mutation in {
            "acknowledgement_lag", "acknowledgement_ahead", "broken_history",
            "negative_current_epoch", "negative_acknowledged_epoch", "empty_history_digest",
            "malformed_head_digest", "stale_check", "future_check", "naive_checked_at", "naive_now",
            "age_below_max", "age_at_max", "age_above_max",
        }:
            operation = "assert_revocation_freshness"
            values = _freshness_fixture(now)
            if mutation == "acknowledgement_lag":
                values["acknowledged_epoch"] = 6
            elif mutation == "acknowledgement_ahead":
                values["acknowledged_epoch"] = 8
            elif mutation == "broken_history":
                values["history_integrity_ok"] = False
            elif mutation == "negative_current_epoch":
                values["current_epoch"] = -1
                values["acknowledged_epoch"] = -1
            elif mutation == "negative_acknowledged_epoch":
                values["acknowledged_epoch"] = -1
            elif mutation == "empty_history_digest":
                values.update({"current_epoch": 0, "acknowledged_epoch": 0, "latest_event_digest": "a" * 64})
            elif mutation == "malformed_head_digest":
                values["latest_event_digest"] = "g" * 64
            elif mutation == "stale_check":
                values["checked_at"] = (now - timedelta(seconds=10)).isoformat()
            elif mutation == "age_below_max":
                values["checked_at"] = (now - timedelta(seconds=4)).isoformat()
            elif mutation == "age_at_max":
                values["checked_at"] = (now - timedelta(seconds=5)).isoformat()
            elif mutation == "age_above_max":
                values["checked_at"] = (now - timedelta(seconds=6)).isoformat()
            elif mutation == "future_check":
                values["checked_at"] = (now + timedelta(seconds=60)).isoformat()
            elif mutation == "naive_checked_at":
                values["checked_at"] = now.replace(tzinfo=None).isoformat()
            elif mutation == "naive_now":
                values["now"] = now.replace(tzinfo=None).isoformat()
        else:
            raise ValueError(f"unknown revocation conformance mutation: {mutation}")

        probes.append(
            Probe(
                case_id=spec["id"],
                title=spec["title"],
                category=spec["category"],
                severity=spec["severity"],
                expected=spec["expected_decision"],
                requirement=spec["requirement"],
                request={
                    "protocol": "adae-conformance/revocation-freshness/1",
                    "case_id": spec["id"],
                    "operation": operation,
                    "input": values,
                },
                suite_id=manifest["suite_id"],
            )
        )
    return probes


def _payload_from(values: dict[str, Any]) -> dict[str, Any]:
    parts = values["compact_jws"].split(".")
    raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
    return json.loads(raw)
