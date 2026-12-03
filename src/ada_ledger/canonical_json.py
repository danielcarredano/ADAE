from __future__ import annotations

import hashlib
import json
import math
from typing import Any


class CanonicalizationError(ValueError):
    """Input is not valid for the ADAE JCS profile."""


def _validate_json_value(value: Any, path: str = "$", _seen: set[int] | None = None) -> None:
    if _seen is None:
        _seen = set()
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise CanonicalizationError(f"{path} contains an invalid Unicode surrogate") from exc
        return
    if isinstance(value, int):
        # The JCS serializer performs the IEEE-754 exact-representation check.
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError(f"{path} contains a non-finite JSON number")
        return
    if isinstance(value, (list, dict)):
        marker = id(value)
        if marker in _seen:
            raise CanonicalizationError(f"{path} contains a cyclic reference")
        _seen.add(marker)
        try:
            if isinstance(value, list):
                for index, item in enumerate(value):
                    _validate_json_value(item, f"{path}[{index}]", _seen)
                return
            for key, item in value.items():
                if not isinstance(key, str):
                    raise CanonicalizationError(f"{path} has a non-string object key")
                _validate_json_value(key, f"{path}.<key>", _seen)
                _validate_json_value(item, f"{path}.{key}", _seen)
            return
        finally:
            _seen.remove(marker)
    raise CanonicalizationError(
        f"{path} contains unsupported type {type(value).__name__}; use only JSON values"
    )


def canonicalize_json(value: Any) -> bytes:
    """Return RFC 8785 JCS bytes after enforcing the ADAE JSON input profile.

    Object keys are sorted by UTF-16 code units; strings are not Unicode-normalized;
    numbers use ECMAScript/IEEE-754 serialization. Large identifiers and exact
    monetary values should be encoded as strings when they exceed safe JSON-number
    semantics.
    """
    try:
        _validate_json_value(value)
    except RecursionError as exc:
        raise CanonicalizationError("JSON nesting exceeds the supported depth") from exc
    try:
        import jcs
        result = jcs.canonicalize(value)
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise CanonicalizationError("value cannot be represented as RFC 8785 JCS") from exc
    if not isinstance(result, bytes):
        raise CanonicalizationError("JCS implementation returned a non-byte result")
    return result


def _parse_json_integer(token: str) -> int | float:
    """Interpret JSON integer tokens using RFC 8785's IEEE-754 number model.

    Keep safe integers as Python ints for application-level claim validation.
    Larger integer tokens are parsed as binary64 values, matching JavaScript/JCS
    semantics; callers that need exact large identifiers or amounts must encode
    them as strings. This also makes canonical JSON emitted from an integral
    float stable when it is parsed and canonicalized again.
    """
    value = int(token)
    if abs(value) <= (2**53 - 1):
        return value
    try:
        rounded = float(token)
    except (OverflowError, ValueError) as exc:
        raise CanonicalizationError("JSON integer exceeds the IEEE-754 number range") from exc
    if not math.isfinite(rounded):
        raise CanonicalizationError("JSON integer exceeds the IEEE-754 number range")
    return rounded


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalizationError(f"duplicate JSON property: {key}")
        result[key] = value
    return result


def _reject_nonstandard_constant(value: str) -> None:
    raise CanonicalizationError(f"non-standard JSON numeric constant: {value}")


def parse_json_strict(document: str | bytes) -> Any:
    """Parse UTF-8 JSON while rejecting duplicate properties and NaN/Infinity."""
    if isinstance(document, bytes):
        try:
            source = document.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise CanonicalizationError("JSON document must be valid UTF-8") from exc
    elif isinstance(document, str):
        source = document
    else:
        raise TypeError("document must be str or bytes")
    try:
        parsed = json.loads(
            source,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonstandard_constant,
            parse_int=_parse_json_integer,
        )
    except CanonicalizationError:
        raise
    except (json.JSONDecodeError, UnicodeError, ValueError, RecursionError) as exc:
        raise CanonicalizationError("document is not valid strict JSON") from exc
    try:
        _validate_json_value(parsed)
    except RecursionError as exc:
        raise CanonicalizationError("JSON nesting exceeds the supported depth") from exc
    return parsed


def canonicalize_json_text(document: str | bytes) -> bytes:
    """Strictly parse JSON text, then return its RFC 8785 canonical bytes."""
    return canonicalize_json(parse_json_strict(document))


def sha256_json(value: Any) -> str:
    """Return the lowercase SHA-256 hex digest of canonical JCS bytes."""
    return hashlib.sha256(canonicalize_json(value)).hexdigest()


def sha256_json_text(document: str | bytes) -> str:
    """Return the lowercase SHA-256 hex digest of strict JSON text after JCS."""
    return hashlib.sha256(canonicalize_json_text(document)).hexdigest()

