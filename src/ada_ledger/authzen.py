"""AuthZEN 1.0 request parsing.

Parsing does not authenticate a PEP, evaluate a policy, or authorize an action.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any

MAX_EVALUATION_BYTES = 256 * 1024


class AuthzenRequestError(ValueError):
    """The access evaluation request is not a well-formed AuthZEN object."""


@dataclass(frozen=True)
class AuthzenEntity:
    type: str
    id: str
    properties: dict[str, Any]


@dataclass(frozen=True)
class AuthzenAction:
    name: str
    properties: dict[str, Any]


@dataclass(frozen=True)
class AuthzenEvaluation:
    subject: AuthzenEntity
    action: AuthzenAction
    resource: AuthzenEntity
    context: dict[str, Any]


def _reject_constant(value: str) -> None:
    raise AuthzenRequestError(f"Invalid JSON number: {value}")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise AuthzenRequestError("JSON numbers must be finite")
    return number


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AuthzenRequestError("Duplicate JSON object member")
        result[key] = value
    return result


def _object(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AuthzenRequestError(f"{name} must be an object")
    return value


def _string(value: dict[str, Any], field: str, name: str) -> str:
    item = value.get(field)
    if not isinstance(item, str):
        raise AuthzenRequestError(f"{name}.{field} must be a string")
    return item


def _properties(value: dict[str, Any], name: str) -> dict[str, Any]:
    return _object(value["properties"], f"{name}.properties") if "properties" in value else {}


def _entity(value: Any, name: str) -> AuthzenEntity:
    obj = _object(value, name)
    return AuthzenEntity(
        type=_string(obj, "type", name),
        id=_string(obj, "id", name),
        properties=_properties(obj, name),
    )


def parse_access_evaluation(body: bytes) -> AuthzenEvaluation:
    """Parse one bounded JSON access evaluation request without making a decision.

    Unknown object members are ignored. All properties and context are
    untrusted caller input; deployments must bind identities and policy to
    independently authenticated, tenant-scoped data before authorizing.
    """
    if not isinstance(body, bytes):
        raise TypeError("body must be bytes")
    if len(body) > MAX_EVALUATION_BYTES:
        raise AuthzenRequestError("AuthZEN request body is too large")
    try:
        parsed = json.loads(
            body.decode("utf-8"),
            parse_constant=_reject_constant,
            parse_float=_finite_float,
            object_pairs_hook=_unique_object,
        )
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise AuthzenRequestError("Invalid AuthZEN JSON request") from exc
    obj = _object(parsed, "request")
    subject = _entity(obj.get("subject"), "subject")
    action = _object(obj.get("action"), "action")
    resource = _entity(obj.get("resource"), "resource")
    context = _object(obj["context"], "context") if "context" in obj else {}
    return AuthzenEvaluation(
        subject=subject,
        action=AuthzenAction(name=_string(action, "name", "action"), properties=_properties(action, "action")),
        resource=resource,
        context=context,
    )
