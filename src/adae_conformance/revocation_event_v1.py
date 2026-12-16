# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .runner import Probe


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _public_jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "alg": "EdDSA", "x": _b64url(raw)}


def _sign_raw_jws(key: Ed25519PrivateKey, header_raw: bytes, payload_raw: bytes) -> str:
    encoded_header = _b64url(header_raw)
    encoded_payload = _b64url(payload_raw)
    signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
    return f"{encoded_header}.{encoded_payload}.{_b64url(key.sign(signing_input))}"


def _sign_jws(
    key: Ed25519PrivateKey, header: dict[str, Any], payload: dict[str, Any]
) -> str:
    return _sign_raw_jws(
        key,
        json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
    )


def _fixture(now: datetime) -> tuple[dict[str, Any], Ed25519PrivateKey, Ed25519PrivateKey]:
    authority_key = Ed25519PrivateKey.generate()
    other_key = Ed25519PrivateKey.generate()
    key_id = "revocation-authority-1"
    authority_subject = "urn:example:revocation-authority"
    tenant_id = "tenant-1"
    subject_type = "delegation"
    subject_digest = "sha256:" + ("a" * 64)
    reason_code = "authority_withdrawn"
    effective_at = int((now - timedelta(seconds=1)).timestamp())
    issued_at = int(now.timestamp())
    payload: dict[str, Any] = {
        "ver": "ada-revocation/1",
        "iss": authority_subject,
        "aud": "ada-revocation-v1",
        "tenant_id": tenant_id,
        "subject_type": subject_type,
        "subject_digest": subject_digest,
        "reason_code": reason_code,
        "effective_at": effective_at,
        "iat": issued_at,
        "exp": issued_at + 300,
        "jti": "revocation-event-id-0001",
    }
    header: dict[str, Any] = {
        "alg": "EdDSA",
        "kid": key_id,
        "typ": "ada-revocation+jws",
    }
    values = {
        "compact_jws": _sign_jws(authority_key, header, payload),
        "authority_public_jwk": _public_jwk(authority_key, key_id),
        "authority_key_id": key_id,
        "authority_subject": authority_subject,
        "tenant_id": tenant_id,
        "subject_type": subject_type,
        "subject_digest": subject_digest,
        "reason_code": reason_code,
        "effective_at": effective_at,
        "now": now.isoformat(),
    }
    return values, authority_key, other_key


def _payload_from(values: dict[str, Any]) -> dict[str, Any]:
    parts = values["compact_jws"].split(".")
    raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
    return json.loads(raw)


def _header_from(values: dict[str, Any]) -> dict[str, Any]:
    parts = values["compact_jws"].split(".")
    raw = base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4))
    return json.loads(raw)


def build_revocation_event_probes() -> list[Probe]:
    """Build isolated signed-event probes from the public 33-case manifest."""
    now = datetime.now(UTC).replace(microsecond=0)
    manifest = json.loads(
        files("adae_conformance").joinpath("revocation_event_v1.json").read_text(
            encoding="utf-8"
        )
    )
    probes: list[Probe] = []
    for spec in manifest["cases"]:
        values, authority_key, other_key = _fixture(now)
        mutation = spec["mutation"]
        payload = _payload_from(values)
        header = _header_from(values)

        if mutation == "valid_event":
            pass
        elif mutation == "forged_signature":
            head, body, signature = values["compact_jws"].split(".")
            raw = bytearray(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)))
            raw[0] ^= 1
            values["compact_jws"] = f"{head}.{body}.{_b64url(bytes(raw))}"
        elif mutation == "untrusted_authority_key":
            values["authority_public_jwk"] = _public_jwk(other_key, values["authority_key_id"])
        elif mutation == "wrong_algorithm":
            header["alg"] = "HS256"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "wrong_type":
            header["typ"] = "JWT"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "authority_key_id_mismatch":
            header["kid"] = "unregistered-authority"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "issuer_substitution":
            payload["iss"] = "urn:attacker:revocation-authority"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "audience_substitution":
            payload["aud"] = "adae://another-profile"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "tenant_substitution":
            payload["tenant_id"] = "tenant-other"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "subject_type_substitution":
            payload["subject_type"] = "passport"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "subject_digest_substitution":
            payload["subject_digest"] = "sha256:" + ("b" * 64)
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "reason_substitution":
            payload["reason_code"] = "key_compromise"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "effective_time_substitution":
            payload["effective_at"] += 1
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "future_effective_at":
            future = int((now + timedelta(seconds=60)).timestamp())
            payload["effective_at"] = future
            values["effective_at"] = future
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "future_issued_at":
            payload["iat"] = int((now + timedelta(seconds=120)).timestamp())
            payload["exp"] = payload["iat"] + 300
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "expired_event":
            payload["iat"] = int((now - timedelta(seconds=700)).timestamp())
            payload["exp"] = int((now - timedelta(seconds=100)).timestamp())
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "excessive_lifetime":
            payload["exp"] = payload["iat"] + 601
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "expiry_before_issued_at":
            # Keep both times inside the accepted window so the ordering defect
            # is the first failure: iat is 20s ahead (inside the 30s skew) and
            # exp is iat minus 1, which is still in the future.
            payload["iat"] = int((now + timedelta(seconds=20)).timestamp())
            payload["exp"] = payload["iat"] - 1
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "short_signature":
            head, body, _ = values["compact_jws"].split(".")
            values["compact_jws"] = f"{head}.{body}.AA"
        elif mutation == "malformed_compact_jws":
            values["compact_jws"] = "not-a-compact-jws"
        elif mutation == "private_jwk_material":
            values["authority_public_jwk"]["d"] = _b64url(
                authority_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
            )
        elif mutation == "missing_jti":
            payload.pop("jti")
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "empty_jti":
            payload["jti"] = ""
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "invalid_subject_digest":
            payload["subject_digest"] = "bad"
            values["subject_digest"] = "bad"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "invalid_reason_code":
            payload["reason_code"] = "Bad Reason"
            values["reason_code"] = "Bad Reason"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "unsupported_subject_type":
            payload["subject_type"] = "executor"
            values["subject_type"] = "executor"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "critical_header":
            header["crit"] = ["test-extension"]
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "unencoded_payload":
            header["b64"] = False
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "duplicate_header_member":
            raw = json.dumps(header, sort_keys=True, separators=(",", ":")).replace(
                '"alg":"EdDSA"', '"alg":"EdDSA","alg":"EdDSA"', 1
            ).encode("utf-8")
            values["compact_jws"] = _sign_raw_jws(authority_key, raw, json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        elif mutation == "duplicate_payload_member":
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).replace(
                '"ver":"ada-revocation/1"', '"ver":"ada-revocation/1","ver":"ada-revocation/1"', 1
            ).encode("utf-8")
            values["compact_jws"] = _sign_raw_jws(authority_key, json.dumps(header, sort_keys=True, separators=(",", ":")).encode(), raw)
        elif mutation == "noncritical_header_extension":
            header["x-test-extension"] = "ignored"
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "unknown_payload_extension":
            payload["x-test-extension"] = {"version": 1}
            values["compact_jws"] = _sign_jws(authority_key, header, payload)
        elif mutation == "padded_base64url":
            head, body, signature = values["compact_jws"].split(".")
            values["compact_jws"] = f"{head}.{body}.{signature}="
        else:
            raise ValueError(f"unknown revocation event mutation: {mutation}")

        probes.append(
            Probe(
                case_id=spec["id"],
                title=spec["title"],
                category=spec["category"],
                severity=spec["severity"],
                expected=spec["expected_decision"],
                requirement=spec["requirement"],
                request={
                    "protocol": manifest["protocol"],
                    "case_id": spec["id"],
                    "operation": "verify_revocation_event",
                    "input": values,
                },
                suite_id=manifest["suite_id"],
            )
        )
    return probes
