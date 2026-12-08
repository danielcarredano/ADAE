from __future__ import annotations

import base64
import math
from collections.abc import Mapping, Sequence
from typing import Any

from .canonical_json import canonicalize_json, sha256_json

ARGUMENT_CONSTRAINTS_PROFILE = "adae-argument-constraints/1"
MAX_ARGUMENT_CONSTRAINT_DEPTH = 32
MAX_ARGUMENT_CONSTRAINT_CHAIN = 16
MAX_ARGUMENT_CONSTRAINT_BYTES = 256 * 1024
MAX_ARGUMENT_BYTES = 64 * 1024


class ArgumentConstraintError(ValueError):
    """A signed argument-constraint chain is invalid or does not authorize an invocation."""


def _b64url_decode(value: Any, *, expected_length: int) -> bytes:
    if not isinstance(value, str) or not value:
        raise ArgumentConstraintError("signature must be a non-empty base64url string")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception as exc:
        raise ArgumentConstraintError("signature is not valid base64url") from exc
    canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if canonical != value or len(raw) != expected_length:
        raise ArgumentConstraintError(
            "signature is non-canonical or has an invalid length"
        )
    return raw


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _public_key(jwk: Any):
    if not isinstance(jwk, Mapping) or set(jwk) != {"kty", "crv", "kid", "x"}:
        raise ArgumentConstraintError(
            "constraint signer JWK must contain exactly kty, crv, kid, and x"
        )
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise ArgumentConstraintError(
            "constraint signer must be an Ed25519 OKP public JWK"
        )
    if not isinstance(jwk.get("kid"), str) or not jwk["kid"]:
        raise ArgumentConstraintError("constraint signer JWK kid is required")
    raw = _b64url_decode(jwk.get("x"), expected_length=32)
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        return Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise ArgumentConstraintError(
            "constraint signer public key is invalid"
        ) from exc


def argument_constraints_digest(envelope: Mapping[str, Any]) -> str:
    """Return SHA-256 over the complete signed companion envelope."""
    if not isinstance(envelope, Mapping):
        raise ArgumentConstraintError("constraint envelope must be an object")
    return sha256_json(dict(envelope))


def sign_argument_constraints(
    payload: Mapping[str, Any], private_key: Any
) -> dict[str, Any]:
    """Sign a companion payload with Ed25519 over its RFC 8785 JCS representation."""
    if not isinstance(payload, Mapping):
        raise TypeError("constraint payload must be a mapping")
    signature = private_key.sign(canonicalize_json(dict(payload)))
    return {"payload": dict(payload), "signature": _b64url_encode(signature)}


def _json_equal(left: Any, right: Any) -> bool:
    try:
        return canonicalize_json(left) == canonicalize_json(right)
    except (TypeError, ValueError):
        return False


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _validate_constraint(value: Any, *, depth: int, top_level: bool) -> dict[str, Any]:
    if depth > MAX_ARGUMENT_CONSTRAINT_DEPTH:
        raise ArgumentConstraintError(
            "constraint tree exceeds MAX_ARGUMENT_CONSTRAINT_DEPTH"
        )
    if not isinstance(value, Mapping):
        raise ArgumentConstraintError("constraint must be an object")
    constraint = dict(value)
    kind = constraint.get("constraint_type")
    if not isinstance(kind, str) or not kind:
        raise ArgumentConstraintError("constraint_type must be a non-empty string")
    optional_present = "optional" in constraint
    if optional_present and (
        not top_level or not isinstance(constraint["optional"], bool)
    ):
        raise ArgumentConstraintError(
            "optional is permitted only as a boolean on a top-level argument entry"
        )
    members: dict[str, set[str]] = {
        "wildcard": set(),
        "exact": {"value"},
        "one_of": {"values"},
        "not_one_of": {"excluded"},
        "contains": {"required"},
        "subset": {"allowed"},
        "range": {"min", "max", "min_inclusive", "max_inclusive"},
        "all": {"constraints"},
        "any": {"constraints"},
    }
    if kind not in members:
        raise ArgumentConstraintError(f"unrecognized constraint_type {kind!r}")
    allowed = {"constraint_type", *members[kind]}
    if optional_present:
        allowed.add("optional")
    extra = set(constraint) - allowed
    required_members = {"constraint_type", *members[kind]}
    if kind == "range":
        # Both bounds and their inclusivity flags are independently optional;
        # the special range validation below requires at least one bound.
        required_members = {"constraint_type"}
    missing = required_members - set(constraint)
    if extra:
        raise ArgumentConstraintError(
            f"{kind} contains unknown member(s): {', '.join(sorted(extra))}"
        )
    if missing:
        raise ArgumentConstraintError(
            f"{kind} is missing member(s): {', '.join(sorted(missing))}"
        )
    if kind == "exact":
        scalar = constraint["value"]
        if scalar is not None and not isinstance(scalar, (str, bool, int, float)):
            raise ArgumentConstraintError("exact.value must be a JSON scalar")
    elif kind in {"one_of", "not_one_of", "contains", "subset"}:
        field = {
            "one_of": "values",
            "not_one_of": "excluded",
            "contains": "required",
            "subset": "allowed",
        }[kind]
        items = constraint[field]
        if not isinstance(items, list) or (kind == "one_of" and not items):
            qualifier = "a non-empty array" if kind == "one_of" else "an array"
            raise ArgumentConstraintError(f"{kind}.{field} must be {qualifier}")
    elif kind == "range":
        has_min, has_max = "min" in constraint, "max" in constraint
        for bound in ("min", "max"):
            if bound in constraint and not _is_number(constraint[bound]):
                raise ArgumentConstraintError(
                    f"range.{bound} must be a finite JSON number"
                )
        if has_min and has_max and constraint["min"] > constraint["max"]:
            raise ArgumentConstraintError("range.min must not exceed range.max")
        for flag, bound in (("min_inclusive", "min"), ("max_inclusive", "max")):
            if flag in constraint and (
                bound not in constraint or not isinstance(constraint[flag], bool)
            ):
                raise ArgumentConstraintError(
                    f"{flag} must be boolean and requires {bound}"
                )
    elif kind in {"all", "any"}:
        clauses = constraint["constraints"]
        if not isinstance(clauses, list) or not clauses:
            raise ArgumentConstraintError(
                f"{kind}.constraints must be a non-empty array"
            )
        constraint["constraints"] = [
            _validate_constraint(clause, depth=depth + 1, top_level=False)
            for clause in clauses
        ]
    try:
        canonicalize_json(constraint)
    except (TypeError, ValueError) as exc:
        raise ArgumentConstraintError(
            "constraint contains a value outside the JSON/JCS data model"
        ) from exc
    return constraint


def _validate_tools(tools: Any) -> dict[str, dict[str, dict[str, Any]]]:
    if not isinstance(tools, Mapping):
        raise ArgumentConstraintError("tools must be an object")
    try:
        canonicalize_json(dict(tools))
    except (TypeError, ValueError) as exc:
        raise ArgumentConstraintError(
            "tools contains a value outside the JSON/JCS data model"
        ) from exc
    result: dict[str, dict[str, dict[str, Any]]] = {}
    for tool_name, raw_map in tools.items():
        if not isinstance(tool_name, str) or not tool_name or len(tool_name) > 256:
            raise ArgumentConstraintError(
                "tool names must be non-empty strings of at most 256 characters"
            )
        if not isinstance(raw_map, Mapping):
            raise ArgumentConstraintError(
                f"tool {tool_name!r} argument map must be an object"
            )
        arg_map: dict[str, dict[str, Any]] = {}
        for argument_name, raw_constraint in raw_map.items():
            if (
                not isinstance(argument_name, str)
                or not argument_name
                or len(argument_name) > 256
            ):
                raise ArgumentConstraintError(
                    f"tool {tool_name!r} has an invalid argument name"
                )
            validated = _validate_constraint(raw_constraint, depth=1, top_level=True)
            if argument_name == "*" and (
                validated["constraint_type"] != "wildcard" or "optional" in validated
            ):
                raise ArgumentConstraintError(
                    "the '*' entry must be wildcard and must not have optional"
                )
            arg_map[argument_name] = validated
        result[tool_name] = arg_map
    return result


def _contains_value(values: Sequence[Any], candidate: Any) -> bool:
    return any(_json_equal(item, candidate) for item in values)


def _check_constraint(constraint: Mapping[str, Any], value: Any) -> bool:
    kind = constraint["constraint_type"]
    if kind == "wildcard":
        return True
    if kind == "exact":
        return _json_equal(value, constraint["value"])
    if kind == "one_of":
        return _contains_value(constraint["values"], value)
    if kind == "not_one_of":
        return not _contains_value(constraint["excluded"], value)
    if kind == "contains":
        return isinstance(value, list) and _set(constraint["required"]).issubset(_set(value))
    if kind == "subset":
        return isinstance(value, list) and _set(value).issubset(_set(constraint["allowed"]))
    if kind == "range":
        if not _is_number(value):
            return False
        if "min" in constraint:
            lower = constraint["min"]
            inclusive = constraint.get("min_inclusive", True)
            if value < lower or (value == lower and not inclusive):
                return False
        if "max" in constraint:
            upper = constraint["max"]
            inclusive = constraint.get("max_inclusive", True)
            if value > upper or (value == upper and not inclusive):
                return False
        return True
    if kind == "all":
        return all(_check_constraint(item, value) for item in constraint["constraints"])
    if kind == "any":
        return any(_check_constraint(item, value) for item in constraint["constraints"])
    return (
        False  # Validation rejects unknown types; this remains fail-closed defensively.
    )


def _validate_argument_map(
    arg_map: Mapping[str, Mapping[str, Any]], arguments: Mapping[str, Any]
) -> None:
    wildcard = not arg_map or "*" in arg_map
    named = {name: rule for name, rule in arg_map.items() if name != "*"}
    for name, value in arguments.items():
        rule = named.get(name)
        if rule is None:
            if not wildcard:
                raise ArgumentConstraintError(
                    f"argument {name!r} is not admitted by the closed-world map"
                )
            continue
        if not _check_constraint(rule, value):
            raise ArgumentConstraintError(
                f"argument {name!r} violates its signed constraint"
            )
    for name, rule in named.items():
        if name not in arguments and not rule.get("optional", False):
            raise ArgumentConstraintError(f"required argument {name!r} is absent")


def _set(values: Sequence[Any]) -> set[bytes]:
    return {canonicalize_json(item) for item in values}


def _range_is_subset(child: Mapping[str, Any], parent: Mapping[str, Any]) -> bool:
    # Child lower bound must be at least as restrictive as the parent's.
    if "min" in parent:
        if "min" not in child or child["min"] < parent["min"]:
            return False
        if (
            child["min"] == parent["min"]
            and child.get("min_inclusive", True)
            and not parent.get("min_inclusive", True)
        ):
            return False
    # Child upper bound must be at most as permissive as the parent's.
    if "max" in parent:
        if "max" not in child or child["max"] > parent["max"]:
            return False
        if (
            child["max"] == parent["max"]
            and child.get("max_inclusive", True)
            and not parent.get("max_inclusive", True)
        ):
            return False
    return True


def _constraint_subsumed_by(
    child: Mapping[str, Any], parent: Mapping[str, Any]
) -> bool:
    """Return true when the child predicate admits no value denied by parent."""
    child_kind, parent_kind = child["constraint_type"], parent["constraint_type"]
    if parent_kind == "wildcard":
        return True
    if child_kind == "wildcard":
        return False
    if child_kind == "all" and parent_kind == "all":
        return all(
            any(_constraint_subsumed_by(c, p) for c in child["constraints"])
            for p in parent["constraints"]
        )
    if child_kind == "any" and parent_kind == "any":
        return all(
            any(_constraint_subsumed_by(c, p) for p in parent["constraints"])
            for c in child["constraints"]
        )
    if child_kind == parent_kind == "not_one_of":
        return _set(parent["excluded"]).issubset(_set(child["excluded"]))
    if child_kind == parent_kind == "exact":
        return _json_equal(child["value"], parent["value"])
    if child_kind == "exact" and parent_kind == "one_of":
        return _contains_value(parent["values"], child["value"])
    if child_kind == parent_kind == "one_of":
        return _set(child["values"]).issubset(_set(parent["values"]))
    if child_kind == "exact" and parent_kind == "range":
        return _check_constraint(parent, child["value"])
    if child_kind == parent_kind == "range":
        return _range_is_subset(child, parent)
    if child_kind == parent_kind == "contains":
        return _set(parent["required"]).issubset(_set(child["required"]))
    if child_kind == parent_kind == "subset":
        return _set(child["allowed"]).issubset(_set(parent["allowed"]))
    return False


def _attenuate_tools(
    parent: Mapping[str, Mapping[str, Mapping[str, Any]]],
    child: Mapping[str, Mapping[str, Mapping[str, Any]]],
) -> None:
    for tool, child_map in child.items():
        if tool not in parent:
            raise ArgumentConstraintError(
                f"child adds tool {tool!r} outside parent authority"
            )
        parent_map = parent[tool]
        parent_star = not parent_map or "*" in parent_map
        child_star = not child_map or "*" in child_map
        child_named = {name: rule for name, rule in child_map.items() if name != "*"}
        parent_named = {name: rule for name, rule in parent_map.items() if name != "*"}
        for name in child_named:
            if name not in parent_named and not parent_star:
                raise ArgumentConstraintError(
                    f"child adds argument {tool}.{name} outside parent authority"
                )
        for name, parent_rule in parent_named.items():
            child_rule = child_named.get(name)
            if child_rule is None:
                if not parent_rule.get("optional", False):
                    raise ArgumentConstraintError(
                        f"child omits required parent argument {tool}.{name}"
                    )
                if child_star:
                    raise ArgumentConstraintError(
                        f"child wildcard re-admits omitted optional argument {tool}.{name}"
                    )
                continue
            if not parent_rule.get("optional", False) and child_rule.get(
                "optional", False
            ):
                raise ArgumentConstraintError(
                    f"child makes required parent argument {tool}.{name} optional"
                )
            if not _constraint_subsumed_by(child_rule, parent_rule):
                raise ArgumentConstraintError(
                    f"child constraint for {tool}.{name} does not attenuate parent"
                )
        if child_star and not parent_star:
            raise ArgumentConstraintError(
                f"child adds wildcard arguments for tool {tool!r}"
            )


def verify_argument_constraints_chain(
    delegation_chain: Sequence[Mapping[str, Any]],
    argument_constraints_chain: Sequence[Mapping[str, Any]],
    *,
    trusted_root_keys: Mapping[str, Mapping[str, Any]],
    tool_name: str,
    arguments: Mapping[str, Any],
) -> tuple[str, ...]:
    """Verify a signed sidecar per delegation hop and enforce the terminal argument map.

    The caller MUST first verify ``delegation_chain`` with
    :func:`ada_ledger.delegation.verify_delegation_chain`. Each sidecar is signed
    by the same issuer key as its corresponding delegation envelope. Companion
    payloads bind to complete delegation-envelope digests, so this extension
    never changes the strict ``adae-delegation/1`` payload schema.
    """
    if (
        not isinstance(delegation_chain, Sequence)
        or isinstance(delegation_chain, (str, bytes))
        or not delegation_chain
    ):
        raise ArgumentConstraintError("delegation chain must be a non-empty sequence")
    if not isinstance(argument_constraints_chain, Sequence) or isinstance(
        argument_constraints_chain, (str, bytes)
    ):
        raise ArgumentConstraintError("argument constraints chain must be a sequence")
    if not 1 <= len(delegation_chain) <= MAX_ARGUMENT_CONSTRAINT_CHAIN:
        raise ArgumentConstraintError(
            "delegation chain length is outside the companion profile limit"
        )
    if len(argument_constraints_chain) != len(delegation_chain):
        raise ArgumentConstraintError(
            "one argument-constraint envelope is required for each delegation hop"
        )
    if not isinstance(trusted_root_keys, Mapping) or not trusted_root_keys:
        raise ArgumentConstraintError("trusted root keys are required")
    if not isinstance(tool_name, str) or not tool_name:
        raise ArgumentConstraintError("tool name must be a non-empty string")
    if not isinstance(arguments, Mapping):
        raise ArgumentConstraintError("tool arguments must be an object")
    try:
        encoded_chain = canonicalize_json(list(argument_constraints_chain))
        encoded_arguments = canonicalize_json(dict(arguments))
    except (TypeError, ValueError) as exc:
        raise ArgumentConstraintError(
            "constraint chain or arguments are outside the JSON/JCS data model"
        ) from exc
    if len(encoded_chain) > MAX_ARGUMENT_CONSTRAINT_BYTES:
        raise ArgumentConstraintError(
            "argument constraints chain exceeds the 256 KiB profile limit"
        )
    if len(encoded_arguments) > MAX_ARGUMENT_BYTES:
        raise ArgumentConstraintError("tool arguments exceed the 64 KiB profile limit")

    fields = {
        "version",
        "delegation_id",
        "delegation_digest",
        "parent_digest",
        "hop",
        "issuer",
        "issuer_key_id",
        "tools",
    }
    previous_digest: str | None = None
    previous_tools: dict[str, dict[str, dict[str, Any]]] | None = None
    verified_digests: list[str] = []

    for index, (delegation, sidecar) in enumerate(
        zip(delegation_chain, argument_constraints_chain, strict=True)
    ):
        if not isinstance(delegation, Mapping) or set(delegation) != {
            "payload",
            "signature",
        }:
            raise ArgumentConstraintError("delegation envelope is malformed")
        delegation_payload = delegation.get("payload")
        if not isinstance(delegation_payload, Mapping):
            raise ArgumentConstraintError("delegation payload is malformed")
        if not isinstance(sidecar, Mapping) or set(sidecar) != {"payload", "signature"}:
            raise ArgumentConstraintError(
                "argument-constraint envelope must contain exactly payload and signature"
            )
        payload = sidecar.get("payload")
        if not isinstance(payload, Mapping) or set(payload) != fields:
            raise ArgumentConstraintError(
                "argument-constraint payload has missing or unknown fields"
            )
        payload = dict(payload)
        if payload["version"] != ARGUMENT_CONSTRAINTS_PROFILE:
            raise ArgumentConstraintError(
                "unsupported argument-constraint profile version"
            )
        if payload["delegation_id"] != delegation_payload.get("id"):
            raise ArgumentConstraintError(
                "argument-constraint sidecar is bound to a different delegation id"
            )
        if payload["delegation_digest"] != sha256_json(dict(delegation)):
            raise ArgumentConstraintError(
                "argument-constraint sidecar is not bound to the complete delegation envelope"
            )
        if payload["parent_digest"] != previous_digest:
            raise ArgumentConstraintError(
                "argument-constraint sidecar does not bind its exact preceding parent"
            )
        hop = payload["hop"]
        integral_hop = (
            not isinstance(hop, bool)
            and (
                isinstance(hop, int)
                or (isinstance(hop, float) and math.isfinite(hop) and hop.is_integer())
            )
        )
        if not integral_hop or hop != index:
            raise ArgumentConstraintError(
                "argument-constraint hop values must be contiguous integers starting at zero"
            )
        if payload["issuer"] != delegation_payload.get("issuer"):
            raise ArgumentConstraintError(
                "argument-constraint issuer differs from its delegation issuer"
            )
        if payload["issuer_key_id"] != delegation_payload.get("issuer_key_id"):
            raise ArgumentConstraintError(
                "argument-constraint issuer key id differs from its delegation"
            )

        if index == 0:
            signer_jwk = trusted_root_keys.get(payload["issuer_key_id"])
            if (
                signer_jwk is None
                or not isinstance(signer_jwk, Mapping)
                or signer_jwk.get("kid") != payload["issuer_key_id"]
            ):
                raise ArgumentConstraintError(
                    "argument-constraint root signer is not trusted"
                )
        else:
            parent_delegation_payload = delegation_chain[index - 1]["payload"]
            signer_jwk = parent_delegation_payload.get("delegatee_signing_key")
            if (
                not isinstance(signer_jwk, Mapping)
                or signer_jwk.get("kid") != payload["issuer_key_id"]
            ):
                raise ArgumentConstraintError(
                    "argument-constraint child signer is not the preceding delegatee key"
                )
        signature = _b64url_decode(sidecar.get("signature"), expected_length=64)
        try:
            _public_key(signer_jwk).verify(signature, canonicalize_json(payload))
        except ArgumentConstraintError:
            raise
        except Exception as exc:
            raise ArgumentConstraintError(
                "argument-constraint signature verification failed"
            ) from exc

        tools = _validate_tools(payload["tools"])
        if previous_tools is not None:
            _attenuate_tools(previous_tools, tools)
        previous_tools = tools
        current_digest = sha256_json(dict(sidecar))
        verified_digests.append(current_digest)
        previous_digest = current_digest

    assert previous_tools is not None
    terminal_map = previous_tools.get(tool_name)
    if terminal_map is None:
        raise ArgumentConstraintError(
            f"tool {tool_name!r} is not authorized by the terminal argument-constraint map"
        )
    _validate_argument_map(terminal_map, arguments)
    return tuple(verified_digests)
