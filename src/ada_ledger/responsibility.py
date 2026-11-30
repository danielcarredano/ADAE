from __future__ import annotations

import base64
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .canonical_json import canonicalize_json, sha256_json
from .delegation import DelegationChainError, delegation_digest, verify_delegation_chain
from .trust import TrustAnchorProofError, ed25519_public_key_from_jwk


class ResponsibilityBindingError(ValueError):
    """A responsibility statement or its dual signatures are invalid."""


@dataclass(frozen=True)
class VerifiedResponsibilityRecord:
    tenant_id: str
    record_id: str
    delegation_digest: str
    delegator_principal: str
    delegatee_principal: str
    authority_basis_digest: str
    terms_digest: str
    terms_version: str
    statement_digest: str
    accepted_at: int
    verified_at: int
    permitted_actions: tuple[str, ...]
    prohibited_actions: tuple[str, ...]
    resources: tuple[str, ...]
    obligations: tuple[str, ...]


_STATEMENT_FIELDS = {
    "profile", "record_id", "tenant_id", "delegation_digest",
    "delegator_principal", "delegatee_principal", "authority_basis_digest",
    "terms_digest", "terms_version", "permitted_actions", "prohibited_actions",
    "resources", "obligations", "valid_from", "valid_until",
}
_DIGEST = re.compile(r"^[a-f0-9]{64}$")
_SHA256_DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
_B64URL = re.compile(r"^[A-Za-z0-9_-]{86}$")


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_signature(value: Any) -> bytes:
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise ResponsibilityBindingError("signature must be canonical 64-byte base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "==")
    except Exception as exc:
        raise ResponsibilityBindingError("signature is not valid base64url") from exc
    if len(raw) != 64 or _encode(raw) != value:
        raise ResponsibilityBindingError("signature must be canonical 64-byte base64url")
    return raw


def _string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ResponsibilityBindingError(f"{field} must be a non-empty string")
    return value


def _string_list(value: Any, field: str, *, allow_empty: bool) -> tuple[str, ...]:
    if not isinstance(value, list) or (not allow_empty and not value):
        raise ResponsibilityBindingError(f"{field} must be a {'possibly empty' if allow_empty else 'non-empty'} string array")
    if any(not isinstance(item, str) or not item for item in value):
        raise ResponsibilityBindingError(f"{field} entries must be non-empty strings")
    if len(value) != len(set(value)):
        raise ResponsibilityBindingError(f"{field} must not contain duplicates")
    return tuple(value)


def _integer(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ResponsibilityBindingError(f"{field} must be a non-negative integer")
    return value


def _validate_statement(statement: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(statement, Mapping) or set(statement) != _STATEMENT_FIELDS:
        raise ResponsibilityBindingError("statement has missing or unknown fields")
    result = dict(statement)
    if result["profile"] != "adae-responsibility-statement/1":
        raise ResponsibilityBindingError("unsupported responsibility statement profile")
    for field in (
        "record_id", "tenant_id", "delegator_principal", "delegatee_principal",
        "terms_version",
    ):
        _string(result[field], field)
    if result["delegator_principal"] == result["delegatee_principal"]:
        raise ResponsibilityBindingError("delegator and delegatee must be different principals")
    if not isinstance(result["delegation_digest"], str) or not _DIGEST.fullmatch(result["delegation_digest"]):
        raise ResponsibilityBindingError("delegation_digest must be a lowercase SHA-256 hex digest")
    for field in ("authority_basis_digest", "terms_digest"):
        if not isinstance(result[field], str) or not _SHA256_DIGEST.fullmatch(result[field]):
            raise ResponsibilityBindingError(f"{field} must be a sha256-prefixed digest")
    permitted = _string_list(result["permitted_actions"], "permitted_actions", allow_empty=False)
    prohibited = _string_list(result["prohibited_actions"], "prohibited_actions", allow_empty=True)
    resources = _string_list(result["resources"], "resources", allow_empty=False)
    obligations = _string_list(result["obligations"], "obligations", allow_empty=True)
    if set(permitted).intersection(prohibited):
        raise ResponsibilityBindingError("permitted and prohibited actions must be disjoint")
    valid_from = _integer(result["valid_from"], "valid_from")
    valid_until = _integer(result["valid_until"], "valid_until")
    if valid_from >= valid_until:
        raise ResponsibilityBindingError("valid_from must be earlier than valid_until")
    result["permitted_actions"] = list(permitted)
    result["prohibited_actions"] = list(prohibited)
    result["resources"] = list(resources)
    result["obligations"] = list(obligations)
    return result


def _acceptance_payload(statement: Mapping[str, Any], accepted_at: int) -> dict[str, Any]:
    return {
        "profile": "adae-responsibility-acceptance/1",
        "statement_digest": sha256_json(dict(statement)),
        "delegatee_principal": statement["delegatee_principal"],
        "accepted_at": accepted_at,
    }


def sign_responsibility_record(
    statement: Mapping[str, Any],
    *,
    delegator_private_key: Any,
    delegator_key_id: str,
    delegatee_private_key: Any,
    delegatee_key_id: str,
    accepted_at: datetime | int | None = None,
) -> dict[str, Any]:
    """Create the dual-signed record; acceptance signs the exact statement digest."""
    normalized = _validate_statement(statement)
    for field, value in (("delegator_key_id", delegator_key_id), ("delegatee_key_id", delegatee_key_id)):
        _string(value, field)
    if accepted_at is None:
        accepted_epoch = int(datetime.now(UTC).timestamp())
    elif isinstance(accepted_at, datetime):
        if accepted_at.tzinfo is None:
            raise ValueError("accepted_at must be timezone-aware")
        accepted_epoch = int(accepted_at.timestamp())
    else:
        accepted_epoch = _integer(accepted_at, "accepted_at")
    if not normalized["valid_from"] <= accepted_epoch < normalized["valid_until"]:
        raise ResponsibilityBindingError("acceptance time is outside the statement validity interval")
    try:
        statement_signature = delegator_private_key.sign(canonicalize_json(normalized))
        acceptance = _acceptance_payload(normalized, accepted_epoch)
        acceptance_signature = delegatee_private_key.sign(canonicalize_json(acceptance))
        if not isinstance(statement_signature, bytes) or len(statement_signature) != 64:
            raise TypeError("delegator signer did not return an Ed25519 signature")
        if not isinstance(acceptance_signature, bytes) or len(acceptance_signature) != 64:
            raise TypeError("delegatee signer did not return an Ed25519 signature")
    except Exception as exc:
        raise ResponsibilityBindingError("could not create Ed25519 responsibility signatures") from exc
    return {
        "statement": normalized,
        "delegator_signature": {
            "alg": "EdDSA",
            "kid": delegator_key_id,
            "signature": _encode(statement_signature),
        },
        "delegatee_acceptance": {
            "profile": "adae-responsibility-acceptance/1",
            "accepted_at": accepted_epoch,
            "alg": "EdDSA",
            "kid": delegatee_key_id,
            "signature": _encode(acceptance_signature),
        },
    }


def _trusted_key(
    trusted_principal_keys: Mapping[str, Mapping[str, Mapping[str, Any]]],
    principal: str,
    key_id: str,
):
    principal_keys = trusted_principal_keys.get(principal)
    if not isinstance(principal_keys, Mapping):
        raise ResponsibilityBindingError(f"no trusted signing keys are bound to principal {principal}")
    jwk = principal_keys.get(key_id)
    if not isinstance(jwk, Mapping) or jwk.get("kid") != key_id:
        raise ResponsibilityBindingError(f"signing key {key_id} is not trusted for principal {principal}")
    try:
        return ed25519_public_key_from_jwk(jwk)
    except (TrustAnchorProofError, TypeError, ValueError) as exc:
        raise ResponsibilityBindingError("trusted principal key is not a valid public Ed25519 JWK") from exc


def _verify_signature(public_key: Any, signature_value: Any, message: bytes, label: str) -> None:
    signature = _decode_signature(signature_value)
    try:
        public_key.verify(signature, message)
    except Exception as exc:
        raise ResponsibilityBindingError(f"{label} signature verification failed") from exc


def verify_responsibility_record(
    record: Mapping[str, Any],
    *,
    trusted_principal_keys: Mapping[str, Mapping[str, Mapping[str, Any]]],
    delegation_chain: Sequence[Mapping[str, Any]],
    trusted_root_keys: Mapping[str, Mapping[str, Any]],
    expected_root_issuer: str,
    expected_tenant_id: str,
    expected_audience: str,
    expected_authority_basis_digest: str,
    current_terms_digest: str,
    current_terms_version: str,
    now: datetime | None = None,
    max_chain_length: int = 16,
) -> VerifiedResponsibilityRecord:
    """Verify both parties, the exact delegation hop, tenant, authority and current terms.

    trusted_principal_keys and trusted_root_keys must come from tenant-scoped,
    independently trusted registries. The caller must also enforce current
    revocation state before accepting the returned record for an action.
    """
    if not isinstance(record, Mapping) or set(record) != {
        "statement", "delegator_signature", "delegatee_acceptance"
    }:
        raise ResponsibilityBindingError("record must contain exactly statement and both signatures")
    statement = _validate_statement(record["statement"])
    if not isinstance(trusted_principal_keys, Mapping) or not trusted_principal_keys:
        raise ValueError("trusted_principal_keys must be a non-empty mapping")
    if not isinstance(trusted_root_keys, Mapping) or not trusted_root_keys:
        raise ValueError("trusted_root_keys must be a non-empty mapping")
    for field, expected in (
        ("tenant_id", expected_tenant_id),
        ("authority_basis_digest", expected_authority_basis_digest),
        ("terms_digest", current_terms_digest),
        ("terms_version", current_terms_version),
    ):
        if not isinstance(expected, str) or not expected:
            raise ValueError(f"{field} verification context must be non-empty")
        if statement[field] != expected:
            label = "stale terms" if field in {"terms_digest", "terms_version"} else f"{field} mismatch"
            raise ResponsibilityBindingError(label)

    current = now or datetime.now(UTC)
    if not isinstance(current, datetime) or current.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    now_epoch = int(current.timestamp())
    if now_epoch < statement["valid_from"] or now_epoch >= statement["valid_until"]:
        raise ResponsibilityBindingError("responsibility statement is outside its validity interval")

    if not isinstance(delegation_chain, Sequence) or isinstance(delegation_chain, (str, bytes)) or not delegation_chain:
        raise ResponsibilityBindingError("delegation_chain must be a non-empty sequence")
    matching = []
    for envelope in delegation_chain:
        if not isinstance(envelope, Mapping):
            raise ResponsibilityBindingError("delegation chain contains a malformed envelope")
        try:
            digest = delegation_digest(envelope)
        except Exception as exc:
            raise ResponsibilityBindingError("delegation chain contains an uncanonicalizable envelope") from exc
        if digest == statement["delegation_digest"]:
            matching.append(envelope)
    if len(matching) != 1:
        raise ResponsibilityBindingError("delegation_digest does not identify exactly one signed hop")
    target_payload = matching[0].get("payload")
    if not isinstance(target_payload, Mapping):
        raise ResponsibilityBindingError("matched delegation envelope has no payload")
    if (
        target_payload.get("issuer") != statement["delegator_principal"]
        or target_payload.get("delegatee") != statement["delegatee_principal"]
    ):
        raise ResponsibilityBindingError("responsibility principals do not match the exact delegation hop")
    if not set(statement["permitted_actions"]).issubset(set(target_payload.get("actions", []))):
        raise ResponsibilityBindingError("responsibility permitted actions exceed delegation authority")
    if not set(statement["resources"]).issubset(set(target_payload.get("resources", []))):
        raise ResponsibilityBindingError("responsibility resources exceed delegation authority")

    try:
        for action in statement["permitted_actions"]:
            for resource in statement["resources"]:
                verify_delegation_chain(
                    delegation_chain,
                    trusted_root_keys=trusted_root_keys,
                    expected_root_issuer=expected_root_issuer,
                    expected_audience=expected_audience,
                    required_action=action,
                    required_resource=resource,
                    now=current,
                    max_chain_length=max_chain_length,
                )
    except (DelegationChainError, TypeError, ValueError, KeyError) as exc:
        raise ResponsibilityBindingError("referenced delegation chain did not verify for the responsibility scope") from exc

    delegator_signature = record["delegator_signature"]
    if not isinstance(delegator_signature, Mapping) or set(delegator_signature) != {"alg", "kid", "signature"}:
        raise ResponsibilityBindingError("delegator_signature has missing or unknown fields")
    if delegator_signature["alg"] != "EdDSA":
        raise ResponsibilityBindingError("delegator signature algorithm must be EdDSA")
    delegator_kid = _string(delegator_signature["kid"], "delegator signature kid")
    delegator_key = _trusted_key(
        trusted_principal_keys, statement["delegator_principal"], delegator_kid
    )
    _verify_signature(
        delegator_key, delegator_signature["signature"],
        canonicalize_json(statement), "delegator",
    )

    acceptance = record["delegatee_acceptance"]
    if not isinstance(acceptance, Mapping) or set(acceptance) != {
        "profile", "accepted_at", "alg", "kid", "signature"
    }:
        raise ResponsibilityBindingError("delegatee_acceptance has missing or unknown fields")
    if acceptance["profile"] != "adae-responsibility-acceptance/1" or acceptance["alg"] != "EdDSA":
        raise ResponsibilityBindingError("unsupported delegatee acceptance profile or algorithm")
    accepted_at = _integer(acceptance["accepted_at"], "accepted_at")
    if accepted_at < statement["valid_from"] or accepted_at >= statement["valid_until"] or accepted_at > now_epoch:
        raise ResponsibilityBindingError("delegatee acceptance time is outside the valid statement interval")
    delegatee_kid = _string(acceptance["kid"], "delegatee acceptance kid")
    delegatee_key = _trusted_key(
        trusted_principal_keys, statement["delegatee_principal"], delegatee_kid
    )
    acceptance_payload = _acceptance_payload(statement, accepted_at)
    _verify_signature(
        delegatee_key, acceptance["signature"],
        canonicalize_json(acceptance_payload), "delegatee acceptance",
    )

    return VerifiedResponsibilityRecord(
        tenant_id=statement["tenant_id"],
        record_id=statement["record_id"],
        delegation_digest=statement["delegation_digest"],
        delegator_principal=statement["delegator_principal"],
        delegatee_principal=statement["delegatee_principal"],
        authority_basis_digest=statement["authority_basis_digest"],
        terms_digest=statement["terms_digest"],
        terms_version=statement["terms_version"],
        statement_digest=sha256_json(statement),
        accepted_at=accepted_at,
        verified_at=now_epoch,
        permitted_actions=tuple(statement["permitted_actions"]),
        prohibited_actions=tuple(statement["prohibited_actions"]),
        resources=tuple(statement["resources"]),
        obligations=tuple(statement["obligations"]),
    )

