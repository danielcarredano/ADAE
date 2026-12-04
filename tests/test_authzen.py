from __future__ import annotations

import json

import pytest

from ada_ledger.authzen import AuthzenRequestError, parse_access_evaluation


def request_data():
    return {
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "write"},
        "resource": {"type": "record", "id": "record-1"},
    }


def encode(value):
    return json.dumps(value).encode()


def test_parses_official_style_fixture_and_unknown_fields():
    request = request_data()
    request["subject"]["properties"] = {
        "role": "admin", "number": 1, "bool": True, "null": None, "object": {"x": [1, None]}
    }
    request["action"]["properties"] = {"soft": True}
    request["resource"]["properties"] = {"status": "active"}
    request["context"] = {"environment": {"key": "value"}}
    request["unknown"] = {"ignored": True}
    request["action"]["future"] = "ignored"
    result = parse_access_evaluation(encode(request))
    assert (result.subject.type, result.subject.id, result.action.name, result.resource.id) == (
        "user", "alice", "write", "record-1"
    )
    assert result.subject.properties == request["subject"]["properties"]
    assert result.action.properties == {"soft": True}
    assert result.resource.properties == {"status": "active"}
    assert result.context == {"environment": {"key": "value"}}
    assert not hasattr(result, "unknown")


@pytest.mark.parametrize("entity,field", [
    ("subject", "type"), ("subject", "id"), ("resource", "type"), ("resource", "id"), ("action", "name")
])
@pytest.mark.parametrize("value", [None, 4, True])
def test_rejects_missing_or_non_string_required_fields(entity, field, value):
    request = request_data()
    if value is None:
        del request[entity][field]
    else:
        request[entity][field] = value
    with pytest.raises(AuthzenRequestError):
        parse_access_evaluation(encode(request))


@pytest.mark.parametrize("field", ["subject", "resource", "action", "context"])
@pytest.mark.parametrize("value", [None, "text", [], 5])
def test_rejects_non_object_structures(field, value):
    request = request_data()
    request[field] = value
    with pytest.raises(AuthzenRequestError):
        parse_access_evaluation(encode(request))


@pytest.mark.parametrize("entity", ["subject", "resource", "action"])
def test_rejects_non_object_properties(entity):
    request = request_data()
    request[entity]["properties"] = []
    with pytest.raises(AuthzenRequestError):
        parse_access_evaluation(encode(request))


@pytest.mark.parametrize("body", [
    b"", b"{", b"[]", b"\xff", b'{"subject": NaN}', b'{"context": 1e400}',
    b'{"subject":{}, "subject":{}}',
    '{"subject": {}}'.encode("utf-16"),
    b" " * (256 * 1024 + 1)
])
def test_rejects_malformed_json_and_oversized_input(body):
    with pytest.raises(AuthzenRequestError):
        parse_access_evaluation(body)


def test_defaults_optional_objects_and_does_not_produce_decision():
    result = parse_access_evaluation(encode(request_data()))
    assert result.subject.properties == result.action.properties == result.resource.properties == result.context == {}
    assert not hasattr(result, "decision")
