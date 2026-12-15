from __future__ import annotations

import base64
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from .canonical_json import canonicalize_json, sha256_json


class DelegationChainError(ValueError):
    """A signed delegation chain is invalid or exceeds delegated authority."""


def _decode(value: Any, length: int) -> bytes:
    if not isinstance(value, str) or not value:
        raise DelegationChainError("expected a non-empty base64url value")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception as exc:
        raise DelegationChainError("invalid base64url value") from exc
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value or len(raw) != length:
        raise DelegationChainError("non-canonical base64url value or invalid length")
    return raw


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _public_key(jwk: Mapping[str, Any]):
    if not isinstance(jwk, Mapping) or set(jwk) != {"kty", "crv", "kid", "x"}:
        raise DelegationChainError("public JWK must contain exactly kty, crv, kid, and x")
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise DelegationChainError("signing key must be an Ed25519 OKP JWK")
    if any(k in jwk for k in ("d", "p", "q", "dp", "dq", "qi", "oth")):
        raise DelegationChainError("private key material is forbidden")
    if not isinstance(jwk.get("kid"), str) or not jwk["kid"]:
        raise DelegationChainError("public key requires a kid")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        return Ed25519PublicKey.from_public_bytes(_decode(jwk.get("x"), 32))
    except DelegationChainError:
        raise
    except Exception as exc:
        raise DelegationChainError("invalid Ed25519 public key") from exc


def delegation_digest(envelope: Mapping[str, Any]) -> str:
    """Digest the complete signed envelope, including its signature."""
    return sha256_json(dict(envelope))


def sign_delegation(payload: Mapping[str, Any], private_key: Any) -> dict[str, Any]:
    """Sign a delegation payload using Ed25519 over RFC 8785 JCS bytes."""
    signature = private_key.sign(canonicalize_json(dict(payload)))
    return {"payload": dict(payload), "signature": _encode(signature)}


def _strings(value: Any, field: str) -> set[str]:
    if not isinstance(value, list) or not value or any(not isinstance(v, str) or not v for v in value):
        raise DelegationChainError(f"{field} must be a non-empty string array")
    if len(value) != len(set(value)):
        raise DelegationChainError(f"{field} contains duplicate values")
    return set(value)


def _integer(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise DelegationChainError(f"{field} must be a non-negative integer")
    if value > 2**53 - 1:
        raise DelegationChainError(f"{field} is outside the I-JSON safe integer range")
    return value


_FIELDS = {
    "version", "id", "root_id", "parent_digest", "hop", "issuer", "issuer_key_id",
    "delegatee", "audience", "actions", "resources", "not_before", "expires_at",
    "max_hops", "max_calls", "max_spend_minor", "currency", "delegatee_signing_key",
}
_V1 = "adae-delegation/1"
_V2 = "adae-delegation/2"
_FIELDS_V2 = _FIELDS | {"deny_resources", "max_effect_class"}

# Ordered from least to greatest effect. Callers may supply their own ordering.
DEFAULT_EFFECT_CLASSES: tuple[str, ...] = (
    "read", "write_local", "write_shared", "external_send", "destructive", "financial",
)


def _pattern(value: str, field: str) -> str:
    """Validate a v2 resource pattern: a literal, or a literal prefix followed by one trailing '*'."""
    if "*" in value[:-1]:
        raise DelegationChainError(f"{field} allows '*' only as the final character")
    return value


def _patterns(value: Any, field: str, *, allow_empty: bool = False) -> set[str]:
    if allow_empty and value == []:
        return set()
    return {_pattern(v, field) for v in _strings(value, field)}


def pattern_matches(pattern: str, resource: str) -> bool:
    """True when a literal resource is matched by a v2 pattern."""
    if pattern.endswith("*"):
        return resource.startswith(pattern[:-1])
    return resource == pattern


def pattern_contains(outer: str, inner: str) -> bool:
    """True when every resource matched by ``inner`` is also matched by ``outer``.

    The grammar is a literal or a literal prefix with one trailing '*'. Containment
    is therefore decidable by prefix comparison and this check is exact.
    """
    if not outer.endswith("*"):
        return inner == outer
    prefix = outer[:-1]
    return (inner.removesuffix("*")).startswith(prefix)


def _covered(inner: str, outers: set[str]) -> bool:
    # Sound but not complete for unions: one pattern must contain the inner pattern alone.
    return any(pattern_contains(outer, inner) for outer in outers)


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
    required_effect_class: str | None = None,
    effect_classes: Sequence[str] = DEFAULT_EFFECT_CLASSES,
) -> tuple[str, ...]:
    """Verify parent-authorized, attenuated Ed25519 delegation hops.

    Root trust and root issuer are supplied out-of-band. Every child must be
    signed by the exact public key its parent delegated to that child.
    Revocation and live policy checks remain separate mandatory verifier steps.

    Version ``adae-delegation/1`` hops carry exact resource strings. Version
    ``adae-delegation/2`` hops add trailing-wildcard resource patterns,
    ``deny_resources`` and ``max_effect_class``. A child must be contained in its
    parent allow patterns, must keep every parent deny pattern and must not raise
    the effect class. All hops in one chain must share a version. A v2 chain
    requires ``required_effect_class``.
    """
    if not isinstance(chain, Sequence) or isinstance(chain, (str, bytes)) or not chain:
        raise DelegationChainError("chain must be a non-empty sequence")
    if not isinstance(trusted_root_keys, Mapping) or not trusted_root_keys:
        raise ValueError("trusted_root_keys must be a non-empty mapping")
    if isinstance(max_chain_length, bool) or not isinstance(max_chain_length, int) or not 1 <= max_chain_length <= 64:
        raise ValueError("max_chain_length must be between 1 and 64")
    if len(chain) > max_chain_length:
        raise DelegationChainError("chain exceeds maximum configured depth")
    if any(not isinstance(value, str) or not value for value in
           (expected_root_issuer, expected_audience, required_action, required_resource)):
        raise ValueError("root issuer, audience, action, and resource must be non-empty strings")
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    now_epoch = int(current.timestamp())
    if isinstance(effect_classes, (str, bytes)) or not effect_classes or len(set(effect_classes)) != len(effect_classes) \
            or any(not isinstance(v, str) or not v for v in effect_classes):
        raise ValueError("effect_classes must be a non-empty sequence of distinct strings")
    effect_rank = {name: i for i, name in enumerate(effect_classes)}
    if required_effect_class is not None and required_effect_class not in effect_rank:
        raise ValueError("required_effect_class is not a known effect class")
    first = chain[0] if isinstance(chain[0], Mapping) else {}
    chain_version = first.get("payload", {}).get("version") if isinstance(first.get("payload"), Mapping) else None

    parent: Mapping[str, Any] | None = None
    parent_hash: str | None = None
    parent_child_key: Mapping[str, Any] | None = None
    root_id: str | None = None
    seen = set()
    seen_ids = set()
    verified_ids = []

    for index, envelope in enumerate(chain):
        if not isinstance(envelope, Mapping) or set(envelope) != {"payload", "signature"}:
            raise DelegationChainError("envelope must contain exactly payload and signature")
        payload = envelope["payload"]
        if not isinstance(payload, Mapping) or payload.get("version") not in (_V1, _V2):
            raise DelegationChainError("unsupported delegation version")
        if payload["version"] != chain_version:
            raise DelegationChainError("all hops in a chain must share one delegation version")
        v2 = chain_version == _V2
        if set(payload) != (_FIELDS_V2 if v2 else _FIELDS):
            raise DelegationChainError("delegation payload has missing or unknown fields")
        payload = dict(payload)
        if v2 and index == 0:
            if required_effect_class is None:
                raise ValueError("a v2 delegation chain requires required_effect_class")
            if "*" in required_resource:
                raise ValueError("required_resource must be a literal resource")
        for field in ("id", "root_id", "issuer", "issuer_key_id", "delegatee", "currency"):
            if not isinstance(payload[field], str) or not payload[field]:
                raise DelegationChainError(f"{field} must be a non-empty string")
        if not re.fullmatch(r"[A-Z]{3}", payload["currency"]):
            raise DelegationChainError("currency must be a three-letter uppercase code")
        if isinstance(payload["hop"], bool) or not isinstance(payload["hop"], int) or payload["hop"] != index:
            raise DelegationChainError("hop values must be contiguous and start at zero")

        if index == 0:
            root_id = payload["root_id"]
            if payload["parent_digest"] is not None:
                raise DelegationChainError("root parent_digest must be null")
            if payload["issuer"] != expected_root_issuer:
                raise DelegationChainError("root issuer does not match trusted root principal")
            jwk = trusted_root_keys.get(payload["issuer_key_id"])
            if jwk is None:
                raise DelegationChainError("root key is not trusted")
            if jwk.get("kid") != payload["issuer_key_id"]:
                raise DelegationChainError("trusted root key identifier does not match its JWK")
            seen.add(payload["issuer"])
        else:
            if payload["root_id"] != root_id or payload["parent_digest"] != parent_hash:
                raise DelegationChainError("child does not bind the exact preceding parent")
            if payload["issuer"] != parent["delegatee"]:
                raise DelegationChainError("child issuer is not the preceding delegatee")
            if payload["issuer_key_id"] != parent_child_key["kid"]:
                raise DelegationChainError("child signer is not the key delegated by its parent")
            jwk = parent_child_key

        signature = _decode(envelope["signature"], 64)
        try:
            _public_key(jwk).verify(signature, canonicalize_json(payload))
        except DelegationChainError:
            raise
        except Exception as exc:
            raise DelegationChainError("delegation signature verification failed") from exc

        if payload["id"] in seen_ids:
            raise DelegationChainError("delegation id is repeated within the chain")
        seen_ids.add(payload["id"])
        if payload["delegatee"] in seen or payload["delegatee"] == payload["issuer"]:
            raise DelegationChainError("repeated or self-delegating principal")
        seen.add(payload["delegatee"])
        audience = _strings(payload["audience"], "audience")
        actions = _strings(payload["actions"], "actions")
        if v2:
            resources = _patterns(payload["resources"], "resources")
            denies = _patterns(payload["deny_resources"], "deny_resources", allow_empty=True)
            effect = payload["max_effect_class"]
            if not isinstance(effect, str) or effect not in effect_rank:
                raise DelegationChainError("max_effect_class is not a known effect class")
            resource_ok = any(pattern_matches(p, required_resource) for p in resources) and not any(
                pattern_matches(p, required_resource) for p in denies)
            if effect_rank[required_effect_class] > effect_rank[effect]:
                raise DelegationChainError("requested effect class exceeds delegated ceiling")
        else:
            resources = _strings(payload["resources"], "resources")
            resource_ok = required_resource in resources
        nbf = _integer(payload["not_before"], "not_before")
        exp = _integer(payload["expires_at"], "expires_at")
        hops = _integer(payload["max_hops"], "max_hops")
        calls = _integer(payload["max_calls"], "max_calls")
        spend = _integer(payload["max_spend_minor"], "max_spend_minor")
        if nbf >= exp or now_epoch < nbf or now_epoch >= exp:
            raise DelegationChainError("delegation is outside its validity interval")
        if index > hops or expected_audience not in audience or required_action not in actions or not resource_ok:
            raise DelegationChainError("delegation does not authorize this hop, audience, or action")
        child_key = payload["delegatee_signing_key"]
        if not isinstance(child_key, Mapping):
            raise DelegationChainError("delegatee_signing_key must be a public JWK")
        _public_key(child_key)

        if parent is not None:
            if not audience.issubset(_strings(parent["audience"], "parent audience")):
                raise DelegationChainError("child audience escalates parent authority")
            if not actions.issubset(_strings(parent["actions"], "parent actions")):
                raise DelegationChainError("child actions escalate parent authority")
            if v2:
                parent_resources = _patterns(parent["resources"], "parent resources")
                parent_denies = _patterns(parent["deny_resources"], "parent deny_resources", allow_empty=True)
                if not all(_covered(p, parent_resources) for p in resources):
                    raise DelegationChainError("child resources escalate parent authority")
                if not all(_covered(p, denies) for p in parent_denies):
                    raise DelegationChainError("child drops a parent deny_resources pattern")
                if effect_rank[effect] > effect_rank[parent["max_effect_class"]]:
                    raise DelegationChainError("child raises parent effect class")
            elif not resources.issubset(_strings(parent["resources"], "parent resources")):
                raise DelegationChainError("child resources escalate parent authority")
            if nbf < _integer(parent["not_before"], "parent not_before") or exp > _integer(parent["expires_at"], "parent expires_at"):
                raise DelegationChainError("child validity exceeds parent validity")
            if hops > _integer(parent["max_hops"], "parent max_hops"):
                raise DelegationChainError("child increases parent hop ceiling")
            if calls > _integer(parent["max_calls"], "parent max_calls"):
                raise DelegationChainError("child increases parent call ceiling")
            if spend > _integer(parent["max_spend_minor"], "parent max_spend_minor"):
                raise DelegationChainError("child increases parent spend ceiling")
            if payload["currency"] != parent["currency"]:
                raise DelegationChainError("child changes parent budget currency")

        verified_ids.append(payload["id"])
        parent_hash = delegation_digest(envelope)
        parent, parent_child_key = payload, child_key

    return tuple(verified_ids)

