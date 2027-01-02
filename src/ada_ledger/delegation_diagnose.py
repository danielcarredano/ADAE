"""Report every failing delegation check, not only the first.

``verify_delegation_chain`` stops at the first failure. That is the right
behaviour for a decision, but the reason it reports then depends on check
order. A hop that widens its parent's grant is often also missing the
requested action, so the verifier reports the request-side reason and the
widening is never named.

``diagnose_delegation_chain`` walks the same chain and keeps going after a
request or attenuation failure, so a caller can see both kinds of finding:

- ``request``: a hop does not cover this request (time, hop depth, audience,
  action or resource).
- ``attenuation``: a hop is wider than its parent. The finding names the
  hop's issuer, the principal that signed the wider grant.
- ``structure``: the chain cannot be read further (binding, signature, key or
  field format). The walk stops at the first structural finding because later
  hops cannot be trusted.

Every finding code comes from ``REASON_CODE_CATEGORIES`` in
``ada_ledger.delegation``, the one reason-code registry the verifier also
uses. This module defines no codes of its own; a finding with a code that is
not in the registry raises ``ValueError``. ``DelegationFinding.category`` is
the coarse profile section 8 code, as on ``DelegationChainError``.

This function is diagnostic only. It never authorizes anything. Callers
must still decide with ``verify_delegation_chain``. ``ok`` is True exactly
when ``verify_delegation_chain`` would return, and the test suite checks
that against every delegation conformance vector. It does not assign blame
or judge intent.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .canonical_json import canonicalize_json
from .delegation import (
    _FIELDS,
    REASON_CODE_CATEGORIES,
    DelegationChainError,
    _decode,
    _integer,
    _public_key,
    _strings,
    delegation_digest,
)

STRUCTURE = "structure"
REQUEST = "request"
ATTENUATION = "attenuation"


@dataclass(frozen=True)
class DelegationFinding:
    hop: int | None
    kind: str
    code: str
    message: str
    issuer: str | None = None

    def __post_init__(self) -> None:
        if self.code not in REASON_CODE_CATEGORIES:
            raise ValueError(f"unregistered delegation reason code: {self.code}")

    @property
    def category(self) -> str:
        return REASON_CODE_CATEGORIES[self.code]


@dataclass(frozen=True)
class DelegationDiagnosis:
    findings: tuple[DelegationFinding, ...]
    hops_read: int

    @property
    def ok(self) -> bool:
        return not self.findings

    def of_kind(self, kind: str) -> tuple[DelegationFinding, ...]:
        return tuple(f for f in self.findings if f.kind == kind)


def diagnose_delegation_chain(
    chain: Sequence[Mapping[str, Any]],
    *,
    trusted_root_keys: Mapping[str, Mapping[str, Any]],
    expected_root_issuer: str,
    expected_audience: str,
    required_action: str,
    required_resource: str,
    now: datetime | None = None,
    max_chain_length: int = 16,
) -> DelegationDiagnosis:
    """Return every request and attenuation finding for a chain.

    Arguments match ``verify_delegation_chain``. Invalid arguments raise
    ``ValueError`` as they do there.
    """
    if isinstance(max_chain_length, bool) or not isinstance(max_chain_length, int) or not 1 <= max_chain_length <= 64:
        raise ValueError("max_chain_length must be between 1 and 64")
    if any(not isinstance(value, str) or not value for value in
           (expected_root_issuer, expected_audience, required_action, required_resource)):
        raise ValueError("root issuer, audience, action, and resource must be non-empty strings")
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    now_epoch = int(current.timestamp())

    findings: list[DelegationFinding] = []

    def stop(hop: int | None, code: str | None, message: str, read: int) -> DelegationDiagnosis:
        findings.append(DelegationFinding(hop, STRUCTURE, code, message))
        return DelegationDiagnosis(tuple(findings), read)

    if not isinstance(chain, Sequence) or isinstance(chain, (str, bytes)) or not chain:
        return stop(None, "chain_malformed", "chain must be a non-empty sequence", 0)
    if not isinstance(trusted_root_keys, Mapping) or not trusted_root_keys:
        raise ValueError("trusted_root_keys must be a non-empty mapping")
    if len(chain) > max_chain_length:
        return stop(None, "chain_too_long", "chain exceeds maximum configured depth", 0)

    parent: Mapping[str, Any] | None = None
    parent_hash: str | None = None
    parent_child_key: Mapping[str, Any] | None = None
    root_id: str | None = None
    seen: set[str] = set()
    seen_ids: set[str] = set()

    for index, envelope in enumerate(chain):
        try:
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
            if payload["delegatee"] in seen or payload["delegatee"] == payload["issuer"]:
                raise DelegationChainError("repeated or self-delegating principal", code="principal_cycle")
            audience = _strings(payload["audience"], "audience")
            actions = _strings(payload["actions"], "actions")
            resources = _strings(payload["resources"], "resources")
            nbf = _integer(payload["not_before"], "not_before")
            exp = _integer(payload["expires_at"], "expires_at")
            hops = _integer(payload["max_hops"], "max_hops")
            calls = _integer(payload["max_calls"], "max_calls")
            spend = _integer(payload["max_spend_minor"], "max_spend_minor")
            if nbf >= exp:
                raise DelegationChainError("delegation is outside its validity interval", code="validity_window_empty")
            child_key = payload["delegatee_signing_key"]
            if not isinstance(child_key, Mapping):
                raise DelegationChainError("delegatee_signing_key must be a public JWK", code="key_invalid")
            _public_key(child_key)
        except DelegationChainError as exc:
            return stop(index, exc.code, str(exc), index)

        seen_ids.add(payload["id"])
        seen.add(payload["delegatee"])
        issuer = payload["issuer"]

        def request(code: str, message: str, hop: int = index) -> None:
            findings.append(DelegationFinding(hop, REQUEST, code, message))

        def widened(code: str, message: str, hop: int = index, signer: str = issuer) -> None:
            findings.append(DelegationFinding(hop, ATTENUATION, code, message, signer))

        if now_epoch < nbf:
            request("not_yet_valid", "delegation is not yet valid at the request time")
        if now_epoch >= exp:
            request("expired", "delegation has expired at the request time")
        if index > hops:
            request("hop_exceeds_max_hops", "hop exceeds the delegation's max_hops")
        if expected_audience not in audience:
            request("audience_not_authorized", "delegation does not grant the requested audience")
        if required_action not in actions:
            request("action_not_authorized", "delegation does not grant the requested action")
        if required_resource not in resources:
            request("resource_not_authorized", "delegation does not grant the requested resource")

        if parent is not None:
            if not audience.issubset(set(parent["audience"])):
                widened("audience_widened", "child audience escalates parent authority")
            if not actions.issubset(set(parent["actions"])):
                widened("actions_widened", "child actions escalate parent authority")
            if not resources.issubset(set(parent["resources"])):
                widened("resources_widened", "child resources escalate parent authority")
            if nbf < parent["not_before"] or exp > parent["expires_at"]:
                widened("validity_widened", "child validity exceeds parent validity")
            if hops > parent["max_hops"]:
                widened("hop_ceiling_widened", "child increases parent hop ceiling")
            if calls > parent["max_calls"]:
                widened("call_ceiling_widened", "child increases parent call ceiling")
            if spend > parent["max_spend_minor"]:
                widened("spend_ceiling_widened", "child increases parent spend ceiling")
            if payload["currency"] != parent["currency"]:
                widened("currency_changed", "child changes parent budget currency")

        parent_hash = delegation_digest(envelope)
        parent, parent_child_key = payload, child_key

    return DelegationDiagnosis(tuple(findings), len(chain))
