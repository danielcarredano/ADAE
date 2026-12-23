"""Tests for the WIMSE-Delegation-Chain header parser.

NEG-15 to NEG-18 follow the conformance matrix of the individual draft
draft-ezell-wimse-delegation-interop-profile-01. The draft is not adopted by
the WIMSE working group. These tests check syntax only. They do not check
signatures or DPoP.
"""
from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_ledger.wimse_delegation_chain import (
    HEADER_NAME,
    HEADER_TOO_LARGE,
    INVALID_DELEGATION_CHAIN,
    MAX_HEADER_BYTES,
    WimseDelegationChainError,
    encode_wimse_delegation_chain,
    parse_wimse_delegation_chain,
    parse_wimse_delegation_chain_value,
)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def compact_jws(payload: dict, key: Ed25519PrivateKey | None = None, *, header: dict | None = None,
                raw_header: bytes | None = None, raw_payload: bytes | None = None) -> str:
    key = key or Ed25519PrivateKey.generate()
    header_bytes = raw_header if raw_header is not None else json.dumps(
        header or {"alg": "EdDSA", "typ": "wimse-dt+jwt"}, separators=(",", ":")).encode()
    payload_bytes = raw_payload if raw_payload is not None else json.dumps(
        payload, separators=(",", ":")).encode()
    signing_input = f"{b64u(header_bytes)}.{b64u(payload_bytes)}"
    return f"{signing_input}.{b64u(key.sign(signing_input.encode('ascii')))}"


def chain(n: int = 2) -> list[str]:
    tokens = []
    for i in range(n):
        tokens.append(compact_jws({"iss": f"agent-{i}", "sub": "user-1", "aud": "mcp.example.org",
                                   "jti": f"dt-{i}", "del_depth": i, "del_max_depth": 3}))
    return tokens


def raw_field(document: bytes) -> str:
    return b64u(document)


def rejected(headers, reason: str = INVALID_DELEGATION_CHAIN) -> WimseDelegationChainError:
    with pytest.raises(WimseDelegationChainError) as info:
        parse_wimse_delegation_chain(headers)
    assert info.value.reason_code == reason
    return info.value


# Positive case


def test_valid_two_token_chain_parses_in_order():
    tokens = chain(2)
    value = encode_wimse_delegation_chain(tokens)
    parsed = parse_wimse_delegation_chain([("Host", "mcp.example.org"), (HEADER_NAME, value)])
    assert parsed.field_value == value
    assert [t.compact for t in parsed.tokens] == tokens
    assert parsed.tokens[0].payload["jti"] == "dt-0"
    assert parsed.tokens[1].protected_header["alg"] == "EdDSA"
    assert parsed.leaf == tokens[-1]
    header, payload, _ = tokens[0].split(".")
    assert parsed.tokens[0].signing_input == f"{header}.{payload}".encode("ascii")


def test_header_name_is_case_insensitive_and_mapping_input_works():
    value = encode_wimse_delegation_chain(chain(1))
    assert len(parse_wimse_delegation_chain({"wimse-delegation-chain": value}).tokens) == 1
    assert len(parse_wimse_delegation_chain([(b"WIMSE-DELEGATION-CHAIN", value.encode())]).tokens) == 1


def test_optional_whitespace_around_the_value_is_not_part_of_it():
    value = encode_wimse_delegation_chain(chain(1))
    assert parse_wimse_delegation_chain([(HEADER_NAME, f" {value}\t")]).field_value == value


def test_value_of_exactly_16384_bytes_is_not_rejected_for_size():
    # 12,288 JSON bytes encode to exactly 16,384 unpadded base64url characters.
    key = Ed25519PrivateKey.generate()
    target = 12_288 - len('[""]')
    token = ""
    for header_pad in range(4):
        for payload_pad in range(9000, 9300):
            token = compact_jws({"jti": "dt-0", "pad": "x" * payload_pad}, key,
                                header={"alg": "EdDSA", "pad": "y" * header_pad})
            if len(token) == target:
                break
        if len(token) == target:
            break
    assert len(token) == target
    value = encode_wimse_delegation_chain([token])
    assert len(value) == MAX_HEADER_BYTES
    assert parse_wimse_delegation_chain([(HEADER_NAME, value)]).leaf == token


def test_problem_details_shape_for_a_rejection():
    error = rejected([])
    body = error.problem_details(correlation_id="corr-1")
    assert body == {
        "type": "urn:ietf:params:wimse:error:invalid-delegation-chain",
        "title": "Invalid Delegation Chain",
        "status": 400,
        "detail": f"{HEADER_NAME} is missing",
        "reason_code": "invalid_delegation_chain",
        "outcome_class": "policy",
        "correlation_id": "corr-1",
    }


# NEG-15: empty chain


def test_neg15_empty_array_is_400():
    error = rejected([(HEADER_NAME, raw_field(b"[]"))])
    assert error.status == 400


def test_empty_field_value_is_400():
    assert rejected([(HEADER_NAME, "")]).status == 400


def test_missing_header_is_400():
    assert rejected({"Authorization": "DPoP x"}).status == 400


# NEG-16: duplicate header


def test_neg16_duplicate_header_is_400():
    value = encode_wimse_delegation_chain(chain(1))
    error = rejected([(HEADER_NAME, value), (HEADER_NAME, value)])
    assert error.status == 400


def test_neg16_duplicate_header_with_different_case_is_400():
    value = encode_wimse_delegation_chain(chain(1))
    rejected([(HEADER_NAME, value), ("wimse-delegation-chain", value)])


def test_neg16_duplicate_header_as_list_value_is_400():
    value = encode_wimse_delegation_chain(chain(1))
    rejected({HEADER_NAME: [value, value]})


def test_neg16_comma_combined_fields_are_400():
    value = encode_wimse_delegation_chain(chain(1))
    rejected([(HEADER_NAME, f"{value}, {value}")])


def test_duplicate_header_wins_over_oversize():
    rejected([(HEADER_NAME, "A" * (MAX_HEADER_BYTES + 10)), (HEADER_NAME, "B")])


def test_duplicate_array_entries_are_400():
    token = chain(1)[0]
    rejected([(HEADER_NAME, encode_wimse_delegation_chain([token, token]))])


# NEG-17: bad encoding or duplicate key


@pytest.mark.parametrize("value", [
    "not*base64url",
    raw_field(b'["a.b.c"]') + "=",
    base64.urlsafe_b64encode(b'["x"]').decode("ascii").replace("=", "") + "==",
    "A",
    "W11",  # "[]" with non-zero trailing bits.
])
def test_neg17_invalid_base64url_is_400(value):
    rejected([(HEADER_NAME, value)])


def test_neg17_standard_base64_alphabet_is_400():
    document = json.dumps(chain(1)).encode() + b" " * 3
    standard = base64.b64encode(document).decode("ascii").rstrip("=")
    if "+" not in standard and "/" not in standard:
        standard = standard[:-1] + "+"
    rejected([(HEADER_NAME, standard)])


def test_neg17_invalid_utf8_is_400():
    rejected([(HEADER_NAME, raw_field(b'["\xff"]'))])


def test_neg17_unpaired_surrogate_is_400():
    rejected([(HEADER_NAME, raw_field(b'["\\ud800"]'))])


@pytest.mark.parametrize("document", [b"{}", b'"x"', b"1", b"null", b"[1]", b"[{}]", b'[["a"]]', b"[,]",
                                      b'["a",]', b'/* c */ ["a"]', b"[NaN]"])
def test_neg17_non_array_or_non_string_entries_are_400(document):
    rejected([(HEADER_NAME, raw_field(document))])


def test_neg17_adae_envelope_objects_are_not_accepted():
    envelope = {"payload": {"version": "adae-delegation/1"}, "signature": "AA"}
    rejected([(HEADER_NAME, raw_field(json.dumps([envelope]).encode()))])


def test_neg17_duplicate_key_in_outer_document_is_400():
    rejected([(HEADER_NAME, raw_field(b'[{"a":1,"a":2}]'))])


def test_neg17_duplicate_key_in_jws_payload_is_400():
    token = compact_jws({}, raw_payload=b'{"jti":"dt-0","jti":"dt-1"}')
    error = rejected([(HEADER_NAME, encode_wimse_delegation_chain([token]))])
    assert "duplicate" in error.detail


def test_neg17_duplicate_key_in_jws_header_is_400():
    token = compact_jws({"jti": "dt-0"}, raw_header=b'{"alg":"EdDSA","alg":"none"}')
    rejected([(HEADER_NAME, encode_wimse_delegation_chain([token]))])


@pytest.mark.parametrize("entry", [
    "a.b",
    "a.b.c.d",
    "..",
    f"{b64u(b'{}')}.{b64u(b'{}')}.",
])
def test_neg17_malformed_compact_jws_is_400(entry):
    rejected([(HEADER_NAME, encode_wimse_delegation_chain([entry]))])


@pytest.mark.parametrize("header", [{"typ": "x"}, {"alg": "none"}, {"alg": "NONE"}, {"alg": ""},
                                    {"alg": "EdDSA", "b64": False}])
def test_neg17_unacceptable_jws_header_is_400(header):
    token = compact_jws({"jti": "dt-0"}, header=header)
    rejected([(HEADER_NAME, encode_wimse_delegation_chain([token]))])


def test_neg17_jws_payload_that_is_not_an_object_is_400():
    token = compact_jws({}, raw_payload=b'["x"]')
    rejected([(HEADER_NAME, encode_wimse_delegation_chain([token]))])


def test_neg17_padded_jws_part_is_400():
    header, payload, signature = chain(1)[0].split(".")
    rejected([(HEADER_NAME, encode_wimse_delegation_chain([f"{header}.{payload}.{signature}=="]))])


def test_neg17_non_ascii_value_is_400():
    rejected([(HEADER_NAME, "é" + encode_wimse_delegation_chain(chain(1)))])


def test_non_string_value_is_400():
    rejected([(HEADER_NAME, 42)])


# NEG-18: header over 16,384 bytes


def test_neg18_value_over_16384_bytes_is_431():
    tokens = [compact_jws({"jti": f"dt-{i}", "pad": "x" * 2000}) for i in range(8)]
    value = encode_wimse_delegation_chain(tokens)
    assert len(value) > MAX_HEADER_BYTES
    error = rejected([(HEADER_NAME, value)], HEADER_TOO_LARGE)
    assert error.status == 431
    assert error.type_urn == "urn:ietf:params:wimse:error:header-too-large"


def test_neg18_one_byte_over_is_431_even_if_garbage():
    error = rejected([(HEADER_NAME, "A" * (MAX_HEADER_BYTES + 1))], HEADER_TOO_LARGE)
    assert error.status == 431


def test_neg18_oversize_non_ascii_value_is_431():
    rejected([(HEADER_NAME, "é" * MAX_HEADER_BYTES)], HEADER_TOO_LARGE)


def test_neg18_bytes_value_over_limit_is_431():
    with pytest.raises(WimseDelegationChainError) as info:
        parse_wimse_delegation_chain_value(b"A" * (MAX_HEADER_BYTES + 1))
    assert info.value.status == 431


def test_encode_rejects_empty_chain():
    with pytest.raises(ValueError):
        encode_wimse_delegation_chain([])
