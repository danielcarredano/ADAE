from __future__ import annotations

import hashlib

import pytest

from ada_ledger.canonical_json import (
    CanonicalizationError,
    canonicalize_json,
    canonicalize_json_text,
    parse_json_strict,
    sha256_json,
    sha256_json_text,
)


def test_rfc8785_section_3_2_sample_bytes():
    value = {
        "numbers": [
            333333333.33333329,
            1e30,
            4.50,
            2e-3,
            1e-27,
        ],
        "string": '€$\u000f\nA\'B"\\\\"/',
        "literals": [None, True, False],
    }
    expected = (
        b'{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
        b'"string":"\xe2\x82\xac$\\u000f\\nA\'B\\"\\\\\\\\\\\"/"}'
    )
    assert canonicalize_json(value) == expected


def test_rfc8785_utf16_property_sort_order():
    value = {
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001f600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "\u00f6": "Latin Small Letter O With Diaeresis",
    }
    output = canonicalize_json(value).decode("utf-8")
    labels = [
        "Carriage Return",
        "One",
        "Control",
        "Latin Small Letter O With Diaeresis",
        "Euro Sign",
        "Emoji: Grinning Face",
        "Hebrew Letter Dalet With Dagesh",
    ]
    positions = [output.index(f'"{label}"') for label in labels]
    assert positions == sorted(positions)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (-0.0, b"0"),
        (5e-324, b"5e-324"),
        (1e-6, b"0.000001"),
        (1e-7, b"1e-7"),
        (1e21, b"1e+21"),
        (333333333.33333329, b"333333333.3333333"),
    ],
)
def test_ecmascript_number_serialization(value, expected):
    assert canonicalize_json(value) == expected


def test_recursive_object_sorting_and_array_order():
    assert canonicalize_json({"z": [{"b": 2, "a": 1}], "a": 0}) == (
        b'{"a":0,"z":[{"a":1,"b":2}]}'
    )


def test_json_text_duplicate_properties_are_rejected_at_every_depth():
    for document in (
        '{"x":1,"x":2}',
        '{"outer":{"same":1,"same":2}}',
        '[{"x":1,"x":2}]',
    ):
        with pytest.raises(CanonicalizationError, match="duplicate JSON property"):
            parse_json_strict(document)


@pytest.mark.parametrize("document", ['{"n":NaN}', '{"n":Infinity}', '{"n":-Infinity}'])
def test_nonstandard_numeric_constants_are_rejected(document):
    with pytest.raises(CanonicalizationError, match="non-standard JSON numeric constant"):
        canonicalize_json_text(document)


def test_invalid_unicode_and_unsupported_python_values_are_rejected():
    with pytest.raises(CanonicalizationError, match="surrogate"):
        canonicalize_json({"bad": "\ud800"})
    with pytest.raises(CanonicalizationError, match="non-string"):
        canonicalize_json({1: "not a JSON object key"})
    with pytest.raises(CanonicalizationError, match="unsupported type"):
        canonicalize_json({"tuple": (1, 2)})
    with pytest.raises(CanonicalizationError, match="non-finite"):
        canonicalize_json({"not_a_number": float("nan")})


def test_cyclic_python_containers_are_rejected():
    value = []
    value.append(value)
    with pytest.raises(CanonicalizationError, match="cyclic reference"):
        canonicalize_json(value)


def test_integer_must_be_exactly_representable_as_ieee754():
    with pytest.raises(CanonicalizationError, match="RFC 8785"):
        canonicalize_json({"large": 2**53 + 1})
    assert canonicalize_json({"safe": 2**53 - 1}) == b'{"safe":9007199254740991}'


def test_jcs_does_not_apply_unicode_normalization():
    composed = canonicalize_json({"v": "\u00e9"})
    decomposed = canonicalize_json({"v": "e\u0301"})
    assert composed != decomposed


def test_sha256_is_over_exact_canonical_utf8_bytes():
    value = {"z": 1, "a": "é"}
    expected = hashlib.sha256(b'{"a":"\xc3\xa9","z":1}').hexdigest()
    assert sha256_json(value) == expected
    assert sha256_json_text('{"a":"é","z":1}') == expected
    assert canonicalize_json_text(b'{"z":1,"a":"\xc3\xa9"}') == b'{"a":"\xc3\xa9","z":1}'




def test_large_json_integer_tokens_follow_jcs_binary64_number_semantics():
    # JCS parses JSON numbers as IEEE-754 binary64. This is distinct from
    # canonicalize_json(Python int), which rejects lossy integer values so
    # callers cannot accidentally hash an imprecise Python integer.
    canonical = canonicalize_json_text('{"n":62298199676298890}')
    assert canonical == b'{"n":62298199676298890}'
    assert canonicalize_json_text(canonical) == canonical
    assert canonicalize_json_text('{"n":9007199254740993}') == b'{"n":9007199254740992}'


def test_deep_python_json_raises_canonicalization_error():
    import sys

    value = []
    for _ in range(sys.getrecursionlimit()):
        value = [value]
    with pytest.raises(CanonicalizationError, match="nesting"):
        canonicalize_json(value)
