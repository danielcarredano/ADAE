from __future__ import annotations

import base64
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from .canonical_json import canonicalize_json, sha256_json

# Machine-readable reason codes. Each fine-grained code maps to the coarse
# profile section 8 code it refines. The coarse code stays available as
# ``DelegationChainError.category`` so consumers of the section 8 codes keep
# working. Splitting a code never changes which check blocks or the decision.
REASON_CODE_CATEGORIES: dict[str, str] = {
    "chain_malformed": "chain_malformed",
    "chain_too_long": "chain_too_long",
    "envelope_malformed": "envelope_malformed",
    "unsupported_version": "unsupported_version",
    "field_invalid_identity": "field_invalid",
    "field_invalid_currency": "field_invalid",
    "field_invalid_set": "field_invalid",
    "field_duplicate_value": "field_invalid",
    "field_invalid_integer": "field_invalid",
    "hop_mismatch": "hop_mismatch",
    "parent_binding_mismatch": "parent_binding_mismatch",
    "root_issuer_mismatch": "root_issuer_mismatch",
    "root_key_untrusted": "root_key_untrusted",
    "issuer_not_parent_delegatee": "issuer_not_parent_delegatee",
    "signer_not_delegated_key": "signer_not_delegated_key",
    "key_invalid": "key_invalid",
    "signature_encoding_invalid": "signature_invalid",
    "signature_verification_failed": "signature_invalid",
    "duplicate_id": "duplicate_id",
    "principal_cycle": "principal_cycle",
    "validity_window_empty": "outside_validity",
    "not_yet_valid": "outside_validity",
    "expired": "outside_validity",
    "hop_exceeds_max_hops": "not_authorized",
    "audience_not_authorized": "not_authorized",
    "action_not_authorized": "not_authorized",
    "resource_not_authorized": "not_authorized",
    "audience_widened": "attenuation_violation",
    "actions_widened": "attenuation_violation",
    "resources_widened": "attenuation_violation",
    "validity_widened": "attenuation_violation",
    "hop_ceiling_widened": "attenuation_violation",
    "call_ceiling_widened": "attenuation_violation",
    "spend_ceiling_widened": "attenuation_violation",
    "currency_changed": "attenuation_violation",
}


class DelegationChainError(ValueError):
    """A signed delegation chain is invalid or exceeds delegated authority.

    ``code`` is the fine-grained machine-readable reason code.
    ``category`` is the coarse profile section 8 code it refines.
    The message text is unchanged from earlier releases.
    """

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None and code not in REASON_CODE_CATEGORIES:
            raise ValueError(f"unregistered delegation reason code: {code}")
        self.code = code
        self.category = REASON_CODE_CATEGORIES.get(code) if code is not None else None


def _decode(value: Any, length: int, code: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise DelegationChainError("expected a non-empty base64url value", code=code)
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception as exc:
        raise DelegationChainError("invalid base64url value", code=code) from exc
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value or len(raw) != length:
        raise DelegationChainError("non-canonical base64url value or invalid length", code=code)
    return raw


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _public_key(jwk: Mapping[str, Any]):
    if not isinstance(jwk, Mapping) or set(jwk) != {"kty", "crv", "kid", "x"}:
        raise DelegationChainError("public JWK must contain exactly kty, crv, kid, and x", code="key_invalid")
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise DelegationChainError("signing key must be an Ed25519 OKP JWK", code="key_invalid")
    if any(k in jwk for k in ("d", "p", "q", "dp", "dq", "qi", "oth")):
        raise DelegationChainError("private key material is forbidden", code="key_invalid")
    if not isinstance(jwk.get("kid"), str) or not jwk["kid"]:
        raise DelegationChainError("public key requires a kid", code="key_invalid")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        return Ed25519PublicKey.from_public_bytes(_decode(jwk.get("x"), 32, "key_invalid"))
    except DelegationChainError:
        raise
    except Exception as exc:
        raise DelegationChainError("invalid Ed25519 public key", code="key_invalid") from exc


def delegation_digest(envelope: Mapping[str, Any]) -> str:
    """Digest the complete signed envelope, including its signature."""
    return sha256_json(dict(envelope))


def sign_delegation(payload: Mapping[str, Any], private_key: Any) -> dict[str, Any]:
    """Sign a delegation payload using Ed25519 over RFC 8785 JCS bytes."""
    signature = private_key.sign(canonicalize_json(dict(payload)))
    return {"payload": dict(payload), "signature": _encode(signature)}


def _strings(value: Any, field: str) -> set[str]:
    if not isinstance(value, list) or not value or any(not isinstance(v, str) or not v for v in value):
        raise DelegationChainError(f"{field} must be a non-empty string array", code="field_invalid_set")
    if len(value) != len(set(value)):
        raise DelegationChainError(f"{field} contains duplicate values", code="field_duplicate_value")
    return set(value)


def _integer(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise DelegationChainError(f"{field} must be a non-negative integer", code="field_invalid_integer")
    if value > 2**53 - 1:
        raise DelegationChainError(f"{field} is outside the I-JSON safe integer range", code="field_invalid_integer")
    return value


_FIELDS = {
    "version", "id", "root_id", "parent_digest", "hop", "issuer", "issuer_key_id",
    "delegatee", "audience", "actions", "resources", "not_before", "expires_at",
    "max_hops", "max_calls", "max_spend_minor", "currency", "delegatee_signing_key",
}


def verify_delegation_chain(
    chain: Sequence[Mapping[str, Any]],
    *,
    trusted_root_keys: Mapping[str, Mapping[str, Any]],
    expected_root_issuer: str,
    expected_audience: str,
    required_action: str,
    required_resource: str,
    now: datetime | None = None,
    max_chain_length: int = 16,
) -> tuple[str, ...]:
    """Verify parent-authorized, attenuated Ed25519 delegation hops.

    Root trust and root issuer are supplied out-of-band. Every child must be
    signed by the exact public key its parent delegated to that child.
    Revocation and live policy checks remain separate mandatory verifier steps.
    """
    if not isinstance(chain, Sequence) or isinstance(chain, (str, bytes)) or not chain:
        raise DelegationChainError("chain must be a non-empty sequence", code="chain_malformed")
    if not isinstance(trusted_root_keys, Mapping) or not trusted_root_keys:
        raise ValueError("trusted_root_keys must be a non-empty mapping")
    if isinstance(max_chain_length, bool) or not isinstance(max_chain_length, int) or not 1 <= max_chain_length <= 64:
        raise ValueError("max_chain_length must be between 1 and 64")
    if len(chain) > max_chain_length:
        raise DelegationChainError("chain exceeds maximum configured depth", code="chain_too_long")
    if any(not isinstance(value, str) or not value for value in
           (expected_root_issuer, expected_audience, required_action, required_resource)):
        raise ValueError("root issuer, audience, action, and resource must be non-empty strings")
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    now_epoch = int(current.timestamp())

    parent: Mapping[str, Any] | None = None
    parent_hash: str | None = None
    parent_child_key: Mapping[str, Any] | None = None
    root_id: str | None = None
    seen = set()
    seen_ids = set()
    verified_ids = []

    for index, envelope in enumerate(chain):
        if not isinstance(envelope, Mapping) or set(envelope) != {"payload", "signature"}:
            raise DelegationChainError("envelope must contain exactly payload and signature", code="envelope_malformed")
        payload = envelope["payload"]
        if not isinstance(payload, Mapping) or set(payload) != _FIELDS:
            raise DelegationChainError("delegation payload has missing or unknown fields", code="envelope_malformed")
        payload = dict(payload)
        if payload["version"] != "adae-delegation/1":
            raise DelegationChainError("unsupported delegation version", code="unsupported_version")
        for field in ("id", "root_id", "issuer", "issuer_key_id", "delegatee", "currency"):
            if not isinstance(payload[field], str) or not payload[field]:
                raise DelegationChainError(f"{field} must be a non-empty string", code="field_invalid_identity")
        if not re.fullmatch(r"[A-Z]{3}", payload["currency"]):
            raise DelegationChainError("currency must be a three-letter uppercase code", code="field_invalid_currency")
        if isinstance(payload["hop"], bool) or not isinstance(payload["hop"], int) or payload["hop"] != index:
            raise DelegationChainError("hop values must be contiguous and start at zero", code="hop_mismatch")

        if index == 0:
            root_id = payload["root_id"]
            if payload["parent_digest"] is not None:
                raise DelegationChainError("root parent_digest must be null", code="parent_binding_mismatch")
            if payload["issuer"] != expected_root_issuer:
                raise DelegationChainError("root issuer does not match trusted root principal", code="root_issuer_mismatch")
            jwk = trusted_root_keys.get(payload["issuer_key_id"])
            if jwk is None:
                raise DelegationChainError("root key is not trusted", code="root_key_untrusted")
            if jwk.get("kid") != payload["issuer_key_id"]:
                raise DelegationChainError("trusted root key identifier does not match its JWK", code="root_key_untrusted")
            seen.add(payload["issuer"])
        else:
            if payload["root_id"] != root_id or payload["parent_digest"] != parent_hash:
                raise DelegationChainError("child does not bind the exact preceding parent", code="parent_binding_mismatch")
            if payload["issuer"] != parent["delegatee"]:
                raise DelegationChainError("child issuer is not the preceding delegatee", code="issuer_not_parent_delegatee")
            if payload["issuer_key_id"] != parent_child_key["kid"]:
                raise DelegationChainError("child signer is not the key delegated by its parent", code="signer_not_delegated_key")
            jwk = parent_child_key

        signature = _decode(envelope["signature"], 64, "signature_encoding_invalid")
        try:
            _public_key(jwk).verify(signature, canonicalize_json(payload))
        except DelegationChainError:
            raise
        except Exception as exc:
            raise DelegationChainError("delegation signature verification failed", code="signature_verification_failed") from exc

        if payload["id"] in seen_ids:
            raise DelegationChainError("delegation id is repeated within the chain", code="duplicate_id")
        seen_ids.add(payload["id"])
        if payload["delegatee"] in seen or payload["delegatee"] == payload["issuer"]:
            raise DelegationChainError("repeated or self-delegating principal", code="principal_cycle")
        seen.add(payload["delegatee"])
        audience = _strings(payload["audience"], "audience")
        actions = _strings(payload["actions"], "actions")
        resources = _strings(payload["resources"], "resources")
        nbf = _integer(payload["not_before"], "not_before")
        exp = _integer(payload["expires_at"], "expires_at")
        hops = _integer(payload["max_hops"], "max_hops")
        calls = _integer(payload["max_calls"], "max_calls")
        spend = _integer(payload["max_spend_minor"], "max_spend_minor")
        # One check, split into ordered sub-reasons. The message is unchanged.
        if nbf >= exp:
            raise DelegationChainError("delegation is outside its validity interval", code="validity_window_empty")
        if now_epoch < nbf:
            raise DelegationChainError("delegation is outside its validity interval", code="not_yet_valid")
        if now_epoch >= exp:
            raise DelegationChainError("delegation is outside its validity interval", code="expired")
        if index > hops:
            raise DelegationChainError("delegation does not authorize this hop, audience, or action", code="hop_exceeds_max_hops")
        if expected_audience not in audience:
            raise DelegationChainError("delegation does not authorize this hop, audience, or action", code="audience_not_authorized")
        if required_action not in actions:
            raise DelegationChainError("delegation does not authorize this hop, audience, or action", code="action_not_authorized")
        if required_resource not in resources:
            raise DelegationChainError("delegation does not authorize this hop, audience, or action", code="resource_not_authorized")
        child_key = payload["delegatee_signing_key"]
        if not isinstance(child_key, Mapping):
            raise DelegationChainError("delegatee_signing_key must be a public JWK", code="key_invalid")
        _public_key(child_key)

        if parent is not None:
            if not audience.issubset(_strings(parent["audience"], "parent audience")):
                raise DelegationChainError("child audience escalates parent authority", code="audience_widened")
            if not actions.issubset(_strings(parent["actions"], "parent actions")):
                raise DelegationChainError("child actions escalate parent authority", code="actions_widened")
            if not resources.issubset(_strings(parent["resources"], "parent resources")):
                raise DelegationChainError("child resources escalate parent authority", code="resources_widened")
            if nbf < _integer(parent["not_before"], "parent not_before") or exp > _integer(parent["expires_at"], "parent expires_at"):
                raise DelegationChainError("child validity exceeds parent validity", code="validity_widened")
            if hops > _integer(parent["max_hops"], "parent max_hops"):
                raise DelegationChainError("child increases parent hop ceiling", code="hop_ceiling_widened")
            if calls > _integer(parent["max_calls"], "parent max_calls"):
                raise DelegationChainError("child increases parent call ceiling", code="call_ceiling_widened")
            if spend > _integer(parent["max_spend_minor"], "parent max_spend_minor"):
                raise DelegationChainError("child increases parent spend ceiling", code="spend_ceiling_widened")
            if payload["currency"] != parent["currency"]:
                raise DelegationChainError("child changes parent budget currency", code="currency_changed")

        verified_ids.append(payload["id"])
        parent_hash = delegation_digest(envelope)
        parent, parent_child_key = payload, child_key

    return tuple(verified_ids)

