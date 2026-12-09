from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas/adae-argument-constraints-v1.schema.json").read_text())
VECTORS = json.loads((ROOT / "conformance/argument-constraints-v1/vectors.json").read_text())


def _chain_with_tools(tools):
    envelope = copy.deepcopy(VECTORS["argument_constraints_chain"][0])
    envelope["payload"]["tools"] = tools
    return [envelope]


def test_schema_treats_only_literal_star_as_wildcard_key():
    jsonschema.validate(
        _chain_with_tools({"payment:read": {"*\n": {"constraint_type": "exact", "value": "ok"}}}),
        SCHEMA,
    )
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(
            _chain_with_tools({"payment:read": {"*": {"constraint_type": "exact", "value": "ok"}}}),
            SCHEMA,
        )


def test_schema_rejects_trailing_newlines_in_signature_and_digest():
    valid = copy.deepcopy(VECTORS["argument_constraints_chain"])
    jsonschema.validate(valid, SCHEMA)

    bad_signature = copy.deepcopy(valid)
    bad_signature[0]["signature"] += "\n"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad_signature, SCHEMA)

    bad_digest = copy.deepcopy(valid)
    bad_digest[0]["payload"]["delegation_digest"] += "\n"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad_digest, SCHEMA)
