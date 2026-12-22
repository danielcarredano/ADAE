"""ADAE delegation check for one MCP tool call. It has no ContextForge dependency.

Test environments only. ADAE is alpha and has no independent audit.

``check_tool_call`` decides one tool call from the ADAE evidence the caller sent
in HTTP headers. ``adae_contextforge_plugin.py`` wraps it as a ContextForge
``tool_pre_invoke`` plugin. Every failure is a deny with a stable code.

Checks in order:

1. Decode the headers. A missing or malformed delegation chain is a deny.
2. The leaf hop must name ``mcp.tools.call:<tool>``. Otherwise the tool is out
   of scope.
3. ``ada_ledger.delegation.verify_delegation_chain`` checks every signature,
   the trusted root, the audience, the resource, the validity window and the
   scope narrowing at each hop for this exact action.
4. ``ada_ledger.argument_constraints.verify_argument_constraints_chain`` checks
   the signed argument-constraint sidecars and the tool arguments. A missing
   sidecar chain is a deny unless the config turns this check off.
5. ``ada_ledger.binding.verify_delegatee_proof`` checks that the caller holds
   the last delegatee key and signed this exact tool call with these arguments.
6. The proof ``jti`` is accepted once per process.
"""
from __future__ import annotations

import base64
import binascii
import json
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ada_ledger.argument_constraints import (
    ArgumentConstraintError,
    verify_argument_constraints_chain,
)
from ada_ledger.binding import CrossLayerBindingError, verify_delegatee_proof
from ada_ledger.canonical_json import canonicalize_json
from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    verify_delegation_chain,
)

TOOL_ACTION_PREFIX = "mcp.tools.call:"

DELEGATION_HEADER = "x-adae-delegation"
PROOF_HEADER = "x-adae-delegatee-proof"
ARGUMENT_CONSTRAINTS_HEADER = "x-adae-argument-constraints"
EVIDENCE_HEADERS = (DELEGATION_HEADER, PROOF_HEADER, ARGUMENT_CONSTRAINTS_HEADER)

DEFAULT_MAX_HEADER_BYTES = 32 * 1024

# Stable violation codes. The plugin returns one of these on every deny.
ATTESTATION_MISSING = "ADAE_ATTESTATION_MISSING"
ATTESTATION_MALFORMED = "ADAE_ATTESTATION_MALFORMED"
TOOL_OUT_OF_SCOPE = "ADAE_TOOL_OUT_OF_SCOPE"
DELEGATION_EXPIRED = "ADAE_DELEGATION_EXPIRED"
DELEGATION_INVALID = "ADAE_DELEGATION_INVALID"
ARGUMENT_CONSTRAINTS_MISSING = "ADAE_ARGUMENT_CONSTRAINTS_MISSING"
ARGUMENTS_OUT_OF_SCOPE = "ADAE_ARGUMENTS_OUT_OF_SCOPE"
PROOF_MISSING = "ADAE_PROOF_MISSING"
PROOF_INVALID = "ADAE_PROOF_INVALID"
PROOF_REPLAYED = "ADAE_PROOF_REPLAYED"
INTERNAL_ERROR = "ADAE_INTERNAL_ERROR"

REASONS = {
    ATTESTATION_MISSING: "Delegation attestation missing",
    ATTESTATION_MALFORMED: "Delegation attestation malformed",
    TOOL_OUT_OF_SCOPE: "Tool not in delegated scope",
    DELEGATION_EXPIRED: "Delegation expired or not yet valid",
    DELEGATION_INVALID: "Delegation chain did not verify",
    ARGUMENT_CONSTRAINTS_MISSING: "Argument constraints missing",
    ARGUMENTS_OUT_OF_SCOPE: "Tool arguments not in delegated scope",
    PROOF_MISSING: "Delegatee proof missing",
    PROOF_INVALID: "Delegatee proof did not verify",
    PROOF_REPLAYED: "Delegatee proof replayed",
    INTERNAL_ERROR: "Delegation check failed",
}


class GateConfigError(ValueError):
    """The plugin config is incomplete or malformed."""


class _Malformed(ValueError):
    pass


@dataclass(frozen=True)
class GateConfig:
    """Verifier settings. All trust inputs come from config and never from the request."""

    trusted_root_keys: Mapping[str, Mapping[str, Any]]
    root_issuer: str
    audience: str
    resource: str
    tenant_id: str
    pop_audience: str
    require_argument_constraints: bool = True
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None) -> GateConfig:
        if not isinstance(raw, Mapping):
            raise GateConfigError("plugin config must be a mapping")
        keys = raw.get("trusted_root_keys")
        if not isinstance(keys, Mapping) or not keys:
            raise GateConfigError("trusted_root_keys must be a non-empty mapping of key id to public JWK")
        for kid, jwk in keys.items():
            if not isinstance(jwk, Mapping) or jwk.get("kid") != kid:
                raise GateConfigError("each trusted root JWK must carry a kid equal to its key")
        values = {}
        for name in ("root_issuer", "audience", "resource", "tenant_id"):
            value = raw.get(name)
            if not isinstance(value, str) or not value:
                raise GateConfigError(f"{name} must be a non-empty string")
            values[name] = value
        pop_audience = raw.get("pop_audience", values["audience"])
        if not isinstance(pop_audience, str) or not pop_audience:
            raise GateConfigError("pop_audience must be a non-empty string")
        require = raw.get("require_argument_constraints", True)
        if not isinstance(require, bool):
            raise GateConfigError("require_argument_constraints must be a boolean")
        limit = raw.get("max_header_bytes", DEFAULT_MAX_HEADER_BYTES)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1024 <= limit <= 256 * 1024:
            raise GateConfigError("max_header_bytes must be an integer between 1024 and 262144")
        return cls(trusted_root_keys={k: dict(v) for k, v in keys.items()}, pop_audience=pop_audience,
                   require_argument_constraints=require, max_header_bytes=limit, **values)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str = ""
    detail: str = ""
    claims: Mapping[str, Any] = field(default_factory=dict)

    @property
    def reason(self) -> str:
        return REASONS.get(self.code, "") if not self.allowed else ""


class ReplayGuard:
    """Accepts each proof ``jti`` once until it expires.

    In memory and per process only. It is not shared between replicas or
    gateway workers and it is lost on restart.
    """

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def consume(self, jti: str, exp: int, now_epoch: int) -> bool:
        with self._lock:
            for key in [k for k, until in self._seen.items() if until < now_epoch]:
                del self._seen[key]
            if jti in self._seen:
                return False
            self._seen[jti] = exp + 1
            return True


def tool_action(tool: str) -> str:
    return TOOL_ACTION_PREFIX + tool


def tool_call_action(tool: str, arguments: Mapping[str, Any] | None, *,
                     audience: str, resource: str) -> dict[str, Any]:
    """The action claim a delegatee signs with ``create_delegatee_proof`` for one tool call."""
    return {
        "action": tool_action(tool),
        "resource": resource,
        "audience": audience,
        "amount_minor": 0,
        "currency": None,
        "parameters": dict(arguments or {}),
    }


def encode_header_value(value: Sequence[Mapping[str, Any]]) -> str:
    """Encode a chain as unpadded base64url of its RFC 8785 JCS bytes."""
    return base64.urlsafe_b64encode(canonicalize_json(list(value))).rstrip(b"=").decode("ascii")


def build_evidence_headers(chain: Sequence[Mapping[str, Any]], proof: str,
                           argument_constraints: Sequence[Mapping[str, Any]] | None = None) -> dict[str, str]:
    """Headers a caller sends with one tool call."""
    headers = {DELEGATION_HEADER: encode_header_value(chain), PROOF_HEADER: proof}
    if argument_constraints is not None:
        headers[ARGUMENT_CONSTRAINTS_HEADER] = encode_header_value(argument_constraints)
    return headers


def normalize_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    """Lower-case the evidence header names. Two spellings of one evidence header are malformed."""
    found: dict[str, str] = {}
    for name, value in (headers or {}).items():
        if not isinstance(name, str):
            continue
        key = name.lower()
        if key not in EVIDENCE_HEADERS:
            continue
        if key in found or not isinstance(value, str):
            raise _Malformed(f"header {key} is repeated or not a string")
        found[key] = value
    return found


def _decode_chain(value: str, *, name: str, limit: int) -> list[dict[str, Any]]:
    if len(value) > limit:
        raise _Malformed(f"header {name} exceeds {limit} bytes")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise _Malformed(f"header {name} is not base64url") from exc
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise _Malformed(f"header {name} is not canonical unpadded base64url")
    try:
        chain = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Malformed(f"header {name} is not JSON") from exc
    if not isinstance(chain, list) or not chain or not all(isinstance(e, dict) for e in chain):
        raise _Malformed(f"header {name} must hold a non-empty JSON array of envelopes")
    return chain


def _deny(code: str, detail: str = "") -> Decision:
    return Decision(allowed=False, code=code, detail=detail)


def check_tool_call(*, tool: str, arguments: Mapping[str, Any] | None, headers: Mapping[str, Any] | None,
                    config: GateConfig, replay_guard: ReplayGuard, now: datetime | None = None) -> Decision:
    """Decide one tool call. Fails closed: anything unexpected is a deny."""
    current = now or datetime.now(UTC)
    arguments = dict(arguments or {})
    if not isinstance(tool, str) or not tool:
        return _deny(TOOL_OUT_OF_SCOPE, "tool name is empty")
    try:
        found = normalize_headers(headers)
        if DELEGATION_HEADER not in found:
            return _deny(ATTESTATION_MISSING, f"header {DELEGATION_HEADER} is absent")
        chain = _decode_chain(found[DELEGATION_HEADER], name=DELEGATION_HEADER, limit=config.max_header_bytes)
        constraints = None
        if ARGUMENT_CONSTRAINTS_HEADER in found:
            constraints = _decode_chain(found[ARGUMENT_CONSTRAINTS_HEADER], name=ARGUMENT_CONSTRAINTS_HEADER,
                                        limit=config.max_header_bytes)
    except _Malformed as exc:
        return _deny(ATTESTATION_MALFORMED, str(exc))

    action = tool_action(tool)
    leaf = chain[-1].get("payload")
    leaf_actions = leaf.get("actions") if isinstance(leaf, Mapping) else None
    if not isinstance(leaf_actions, list) or action not in leaf_actions:
        return _deny(TOOL_OUT_OF_SCOPE, f"leaf delegation does not grant {action}")

    try:
        verify_delegation_chain(chain, trusted_root_keys=config.trusted_root_keys,
                                expected_root_issuer=config.root_issuer, expected_audience=config.audience,
                                required_action=action, required_resource=config.resource, now=current)
    except (DelegationChainError, ValueError, TypeError, KeyError) as exc:
        code = DELEGATION_EXPIRED if "validity interval" in str(exc) else DELEGATION_INVALID
        return _deny(code, str(exc))

    if constraints is None:
        if config.require_argument_constraints:
            return _deny(ARGUMENT_CONSTRAINTS_MISSING, f"header {ARGUMENT_CONSTRAINTS_HEADER} is absent")
    else:
        try:
            verify_argument_constraints_chain(chain, constraints, trusted_root_keys=config.trusted_root_keys,
                                              tool_name=action, arguments=arguments)
        except (ArgumentConstraintError, ValueError, TypeError, KeyError) as exc:
            return _deny(ARGUMENTS_OUT_OF_SCOPE, str(exc))

    proof = found.get(PROOF_HEADER)
    if not proof:
        return _deny(PROOF_MISSING, f"header {PROOF_HEADER} is absent")
    digests = [delegation_digest(env) for env in chain]
    try:
        pop = verify_delegatee_proof(
            proof, delegatee_key=chain[-1]["payload"]["delegatee_signing_key"], audience=config.pop_audience,
            tenant_id=config.tenant_id,
            action=tool_call_action(tool, arguments, audience=config.audience, resource=config.resource),
            chain_digests=digests, now=current)
    except (CrossLayerBindingError, ValueError, TypeError, KeyError) as exc:
        return _deny(PROOF_INVALID, str(exc))
    if not replay_guard.consume(pop["jti"], pop["exp"], int(current.timestamp())):
        return _deny(PROOF_REPLAYED, "proof jti was already used")

    payloads = [env["payload"] for env in chain]
    return Decision(allowed=True, claims={
        "delegate": payloads[-1]["delegatee"],
        "delegator": payloads[-1]["issuer"],
        "root_principal": payloads[0]["issuer"],
        "root_id": payloads[0]["root_id"],
        "action": action,
        "resource": config.resource,
        "expires_at": min(int(p["expires_at"]) for p in payloads),
        "delegation_digests": digests,
        "argument_constraints_checked": constraints is not None,
        "proof_jti": pop["jti"],
    })
