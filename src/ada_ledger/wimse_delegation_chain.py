"""Parse the ``WIMSE-Delegation-Chain`` HTTP header field.

This module covers the step 1 syntax checks of section 2.3 of the individual
Internet-Draft draft-ezell-wimse-delegation-interop-profile-01. That draft is
not adopted by the WIMSE working group and can change. ADAE is alpha and has
no independent audit.

Wire format (draft section 2.3): the field value is the unpadded base64url
encoding of a strict UTF-8 JSON array. Each array element is a compact JWS
string (RFC 7515). Element 0 is the root delegation token.

What this parser checks, in this order (the first failure wins):

1. Exactly one ``WIMSE-Delegation-Chain`` field is present. A missing field or
   a repeated field gives 400 ``invalid_delegation_chain``. Field names match
   case-insensitively.
2. The field value is at most 16,384 bytes. A longer value gives 431
   ``header_too_large``. The value is never truncated.
3. The value is canonical unpadded base64url. It decodes to strict UTF-8 JSON
   with no duplicate member names. The JSON is a non-empty array of strings
   with no duplicate entries. Any failure gives 400
   ``invalid_delegation_chain``.
4. Each entry is a compact JWS with three canonical unpadded base64url parts.
   The protected header and the payload are strict UTF-8 JSON objects with no
   duplicate member names. The header names a string ``alg`` that is not
   ``none``. A detached or unencoded payload (``b64`` other than true) is
   rejected. Any failure gives 400 ``invalid_delegation_chain``.

What this parser does not do:

* It does not verify JWS signatures, ``par_hash`` links, ``sub`` equality,
  lifetimes, audiences, depth or attenuation. Those are draft step 3.
* It does not implement DPoP (RFC 9449). It does not compare the leaf with an
  ``Authorization: DPoP`` token. That is draft step 2. ``ParsedDelegationChain.leaf``
  keeps the exact leaf string so a caller can add that comparison later.
* It does not check ``Idempotency-Key`` or ``action_id``.
* It does not convert ADAE ``adae-delegation/1`` envelopes. Those envelopes are
  JSON objects signed over RFC 8785 JCS bytes. A compact JWS is signed over its
  JWS Signing Input. The two signatures are not interchangeable, so
  ``ada_ledger.delegation.verify_delegation_chain`` cannot verify these
  elements. A JSON object element is rejected here as a non-string entry.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .canonical_json import CanonicalizationError, parse_json_strict

HEADER_NAME = "WIMSE-Delegation-Chain"
MAX_HEADER_BYTES = 16_384

INVALID_DELEGATION_CHAIN = "invalid_delegation_chain"
HEADER_TOO_LARGE = "header_too_large"

_ERROR_TYPES = {
    INVALID_DELEGATION_CHAIN: ("urn:ietf:params:wimse:error:invalid-delegation-chain", 400,
                               "Invalid Delegation Chain"),
    HEADER_TOO_LARGE: ("urn:ietf:params:wimse:error:header-too-large", 431,
                       "Request Header Fields Too Large"),
}

_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_OWS = " \t"


class WimseDelegationChainError(ValueError):
    """The header failed a step 1 check. The request must be rejected."""

    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code
        self.detail = detail
        self.type_urn, self.status, self.title = _ERROR_TYPES[reason_code]

    def problem_details(self, correlation_id: str | None = None) -> dict[str, Any]:
        """Return an RFC 9457 Problem Details object for this failure."""
        body: dict[str, Any] = {
            "type": self.type_urn,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
            "reason_code": self.reason_code,
            "outcome_class": "policy",
        }
        if correlation_id is not None:
            body["correlation_id"] = correlation_id
        return body


@dataclass(frozen=True)
class DelegationToken:
    """One compact JWS from the chain. Its signature is not verified."""

    compact: str
    protected_header: dict[str, Any]
    payload: dict[str, Any]
    signature: bytes

    @property
    def signing_input(self) -> bytes:
        """The JWS Signing Input (RFC 7515 section 5.1) as ASCII bytes."""
        header, payload, _ = self.compact.split(".")
        return f"{header}.{payload}".encode("ascii")


@dataclass(frozen=True)
class ParsedDelegationChain:
    """A chain that passed the step 1 syntax checks. Element 0 is the root."""

    field_value: str
    tokens: tuple[DelegationToken, ...]

    @property
    def leaf(self) -> str:
        """The last compact JWS, byte for byte as received."""
        return self.tokens[-1].compact


def _fail(detail: str) -> WimseDelegationChainError:
    return WimseDelegationChainError(INVALID_DELEGATION_CHAIN, detail)


def _field_values(headers: Mapping[str, Any] | Iterable[tuple[Any, Any]]) -> list[Any]:
    """Collect every value of the header. A mapping value may be a list of values."""
    pairs: Iterable[tuple[Any, Any]]
    if isinstance(headers, Mapping):
        pairs = headers.items()
    else:
        pairs = headers
    wanted = HEADER_NAME.lower()
    values: list[Any] = []
    for item in pairs:
        try:
            name, value = item
        except (TypeError, ValueError) as exc:
            raise _fail("headers must be name and value pairs") from exc
        if isinstance(name, bytes):
            try:
                name = name.decode("ascii")
            except UnicodeDecodeError as exc:
                raise _fail("header name is not ASCII") from exc
        if not isinstance(name, str) or name.lower() != wanted:
            continue
        if isinstance(value, (list, tuple)):
            values.extend(value)
        else:
            values.append(value)
    return values


def _b64url_decode(value: str, what: str) -> bytes:
    if not _B64URL.fullmatch(value) or len(value) % 4 == 1:
        raise _fail(f"{what} is not unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise _fail(f"{what} is not unpadded base64url") from exc
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise _fail(f"{what} is not canonical unpadded base64url")
    return raw


def _strict_json(raw: bytes, what: str) -> Any:
    try:
        return parse_json_strict(raw)
    except (CanonicalizationError, TypeError) as exc:
        raise _fail(f"{what} is not strict UTF-8 JSON: {exc}") from exc


def _parse_compact_jws(entry: str, index: int) -> DelegationToken:
    parts = entry.split(".")
    if len(parts) != 3:
        raise _fail(f"entry {index} is not a compact JWS with three parts")
    header_b64, payload_b64, signature_b64 = parts
    if not header_b64 or not payload_b64 or not signature_b64:
        raise _fail(f"entry {index} has an empty JWS part")
    header = _strict_json(_b64url_decode(header_b64, f"entry {index} header"), f"entry {index} header")
    if not isinstance(header, dict):
        raise _fail(f"entry {index} header is not a JSON object")
    alg = header.get("alg")
    if not isinstance(alg, str) or not alg or alg.lower() == "none":
        raise _fail(f"entry {index} header needs a signing alg other than none")
    if "b64" in header and header["b64"] is not True:
        raise _fail(f"entry {index} uses an unencoded payload")
    payload = _strict_json(_b64url_decode(payload_b64, f"entry {index} payload"), f"entry {index} payload")
    if not isinstance(payload, dict):
        raise _fail(f"entry {index} payload is not a JSON object")
    signature = _b64url_decode(signature_b64, f"entry {index} signature")
    return DelegationToken(compact=entry, protected_header=header, payload=payload, signature=signature)


def parse_wimse_delegation_chain_value(value: Any) -> ParsedDelegationChain:
    """Parse one field value. Use ``parse_wimse_delegation_chain`` to also check uniqueness."""
    if isinstance(value, bytes):
        raw_value = value
    elif isinstance(value, str):
        try:
            raw_value = value.encode("ascii")
        except UnicodeEncodeError as exc:
            if len(value.encode("utf-8", errors="surrogatepass")) > MAX_HEADER_BYTES:
                raise WimseDelegationChainError(
                    HEADER_TOO_LARGE, f"{HEADER_NAME} exceeds {MAX_HEADER_BYTES} bytes") from exc
            raise _fail(f"{HEADER_NAME} is not ASCII") from exc
    else:
        raise _fail(f"{HEADER_NAME} value is not a string")
    raw_value = raw_value.strip(_OWS.encode("ascii"))
    if len(raw_value) > MAX_HEADER_BYTES:
        raise WimseDelegationChainError(HEADER_TOO_LARGE, f"{HEADER_NAME} exceeds {MAX_HEADER_BYTES} bytes")
    try:
        field_value = raw_value.decode("ascii")
    except UnicodeDecodeError as exc:
        raise _fail(f"{HEADER_NAME} is not ASCII") from exc
    if not field_value:
        raise _fail(f"{HEADER_NAME} is empty")
    document = _strict_json(_b64url_decode(field_value, HEADER_NAME), HEADER_NAME)
    if not isinstance(document, list):
        raise _fail(f"{HEADER_NAME} is not a JSON array")
    if not document:
        raise _fail(f"{HEADER_NAME} is an empty array")
    seen: set[str] = set()
    for index, entry in enumerate(document):
        if not isinstance(entry, str):
            raise _fail(f"entry {index} is not a string")
        if entry in seen:
            raise _fail(f"entry {index} repeats an earlier entry")
        seen.add(entry)
    tokens = tuple(_parse_compact_jws(entry, index) for index, entry in enumerate(document))
    return ParsedDelegationChain(field_value=field_value, tokens=tokens)


def parse_wimse_delegation_chain(
    headers: Mapping[str, Any] | Iterable[tuple[Any, Any]],
) -> ParsedDelegationChain:
    """Find and parse the single ``WIMSE-Delegation-Chain`` field. Fails closed.

    ``headers`` is either a list of ``(name, value)`` pairs as received, or a
    mapping. A mapping value may be a list when the server keeps repeated
    fields. A plain ``dict`` with one value per name cannot show repeats, so
    pass the raw pairs when the server has them.
    """
    values = _field_values(headers)
    if not values:
        raise _fail(f"{HEADER_NAME} is missing")
    if len(values) > 1:
        raise _fail(f"{HEADER_NAME} appears more than once")
    return parse_wimse_delegation_chain_value(values[0])


def encode_wimse_delegation_chain(tokens: Iterable[str]) -> str:
    """Encode compact JWS strings as a field value. Order is kept as given."""
    items = list(tokens)
    if not items or not all(isinstance(t, str) for t in items):
        raise ValueError("a chain needs at least one compact JWS string")
    raw = json.dumps(items, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


__all__ = [
    "HEADER_NAME",
    "HEADER_TOO_LARGE",
    "INVALID_DELEGATION_CHAIN",
    "MAX_HEADER_BYTES",
    "DelegationToken",
    "ParsedDelegationChain",
    "WimseDelegationChainError",
    "encode_wimse_delegation_chain",
    "parse_wimse_delegation_chain",
    "parse_wimse_delegation_chain_value",
]
