from __future__ import annotations

import base64
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.argument_constraints import (
    ARGUMENT_CONSTRAINTS_PROFILE,
    ArgumentConstraintError,
    argument_constraints_digest,
    sign_argument_constraints,
    verify_argument_constraints_chain,
)
from ada_ledger.delegation import delegation_digest, sign_delegation


def _jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "x": base64.urlsafe_b64encode(
            key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        .rstrip(b"=")
        .decode("ascii"),
    }


def _fixture():
    root_key, a_key, b_key, c_key = (Ed25519PrivateKey.generate() for _ in range(4))
    signers = [root_key, a_key, b_key]
    keys = [
        _jwk(key, kid)
        for key, kid in zip(
            (root_key, a_key, b_key, c_key),
            ("root-kid", "a-kid", "b-kid", "c-kid"),
            strict=True,
        )
    ]
    now = datetime.now(UTC)
    nbf = int((now - timedelta(minutes=1)).timestamp())
    exp = int((now + timedelta(hours=1)).timestamp())
    specs = [
        ("root-node", "org:root", "root-kid", "agent:a", keys[1]),
        ("child-node", "agent:a", "a-kid", "agent:b", keys[2]),
        ("terminal-node", "agent:b", "b-kid", "agent:c", keys[3]),
    ]
    chain = []
    for hop, (delegation_id, issuer, issuer_kid, delegatee, delegatee_key) in enumerate(
        specs
    ):
        payload = {
            "version": "adae-delegation/1",
            "id": delegation_id,
            "root_id": "root-1",
            "parent_digest": delegation_digest(chain[-1]) if chain else None,
            "hop": hop,
            "issuer": issuer,
            "issuer_key_id": issuer_kid,
            "delegatee": delegatee,
            "audience": ["mcp"],
            "actions": ["pay"],
            "resources": ["account:1"],
            "not_before": nbf,
            "expires_at": exp,
            "max_hops": 3,
            "max_calls": 5,
            "max_spend_minor": 1000,
            "currency": "USD",
            "delegatee_signing_key": delegatee_key,
        }
        chain.append(sign_delegation(payload, signers[hop]))
    return chain, keys[0], signers


def _sidecar_chain(chain, signers, tools_by_hop):
    sidecars = []
    for hop, (delegation, signer, tools) in enumerate(
        zip(chain, signers, tools_by_hop, strict=True)
    ):
        delegation_payload = delegation["payload"]
        payload = {
            "version": ARGUMENT_CONSTRAINTS_PROFILE,
            "delegation_id": delegation_payload["id"],
            "delegation_digest": delegation_digest(delegation),
            "parent_digest": argument_constraints_digest(sidecars[-1])
            if sidecars
            else None,
            "hop": hop,
            "issuer": delegation_payload["issuer"],
            "issuer_key_id": delegation_payload["issuer_key_id"],
            "tools": tools,
        }
        sidecars.append(sign_argument_constraints(payload, signer))
    return sidecars


def _rules(minimum: int, maximum: int):
    return {
        "pay": {
            "amount": {"constraint_type": "range", "min": minimum, "max": maximum},
            "currency": {"constraint_type": "exact", "value": "USD"},
            "memo": {"constraint_type": "exact", "value": "approved", "optional": True},
        }
    }


def _verify(chain, sidecars, root_jwk, args):
    return verify_argument_constraints_chain(
        chain,
        sidecars,
        trusted_root_keys={"root-kid": root_jwk},
        tool_name="pay",
        arguments=args,
    )


def test_signed_sidecar_chain_binds_each_delegation_hop_and_authorizes_leaf_arguments():
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(
        chain, signers, [_rules(0, 100), _rules(10, 90), _rules(20, 80)]
    )

    digests = _verify(chain, sidecars, root_jwk, {"amount": 30, "currency": "USD"})

    assert len(digests) == len(chain) == 3
    assert len(set(digests)) == 3


def test_unbounded_range_is_a_valid_numeric_only_constraint():
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(
        chain, signers, [{"tool": {"value": {"constraint_type": "range"}}}] * 3
    )
    _verify_tool(chain, sidecars, root_jwk, {"value": 1.5}, "tool")
    with pytest.raises(ArgumentConstraintError, match="violates its signed constraint"):
        _verify_tool(chain, sidecars, root_jwk, {"value": "not numeric"}, "tool")


def test_leaf_argument_outside_terminal_range_is_denied():
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(
        chain, signers, [_rules(0, 100), _rules(10, 90), _rules(20, 80)]
    )

    with pytest.raises(ArgumentConstraintError, match="violates its signed constraint"):
        _verify(chain, sidecars, root_jwk, {"amount": 81, "currency": "USD"})


def test_all_constraint_subsumption_matches_each_parent_clause_to_a_child_clause():
    chain, root_jwk, signers = _fixture()
    parent = {
        "tool": {
            "value": {
                "constraint_type": "all",
                "constraints": [
                    {"constraint_type": "range", "min": 0, "max": 10},
                    {"constraint_type": "exact", "value": 5},
                ],
            }
        }
    }
    child = {
        "tool": {
            "value": {
                "constraint_type": "all",
                "constraints": [
                    {"constraint_type": "range", "min": 2, "max": 8},
                    {"constraint_type": "exact", "value": 5},
                ],
            }
        }
    }
    sidecars = _sidecar_chain(chain, signers, [parent, child, child])
    _verify_tool(chain, sidecars, root_jwk, {"value": 5}, "tool")

    widened = {
        "tool": {
            "value": {
                "constraint_type": "all",
                "constraints": [
                    {"constraint_type": "range", "min": -1, "max": 11},
                ],
            }
        }
    }
    widened_chain = _sidecar_chain(chain, signers, [parent, widened, widened])
    with pytest.raises(ArgumentConstraintError, match="does not attenuate parent"):
        _verify_tool(chain, widened_chain, root_jwk, {"value": 5}, "tool")


def test_child_cannot_widen_parent_range():
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(
        chain, signers, [_rules(10, 90), _rules(0, 90), _rules(20, 80)]
    )

    with pytest.raises(ArgumentConstraintError, match="does not attenuate parent"):
        _verify(chain, sidecars, root_jwk, {"amount": 30, "currency": "USD"})


def test_sidecar_signature_tampering_is_rejected():
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(chain, signers, [_rules(0, 100)] * 3)
    tampered = deepcopy(sidecars)
    tampered[1]["payload"]["tools"]["pay"]["currency"]["value"] = "EUR"

    with pytest.raises(ArgumentConstraintError, match="signature verification failed"):
        _verify(chain, tampered, root_jwk, {"amount": 30, "currency": "EUR"})


def test_sidecar_must_bind_exact_complete_delegation_envelope():
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(chain, signers, [_rules(0, 100)] * 3)
    tampered = deepcopy(chain)
    tampered[1]["payload"]["id"] = "other-delegation"

    with pytest.raises(
        ArgumentConstraintError,
        match="different delegation id|complete delegation envelope",
    ):
        _verify(tampered, sidecars, root_jwk, {"amount": 30, "currency": "USD"})


def test_sidecar_parent_digest_and_chain_length_are_checked():
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(chain, signers, [_rules(0, 100)] * 3)
    tampered = deepcopy(sidecars)
    tampered[2]["payload"]["parent_digest"] = "0" * 64
    with pytest.raises(ArgumentConstraintError, match="preceding parent"):
        _verify(chain, tampered, root_jwk, {"amount": 30, "currency": "USD"})
    with pytest.raises(
        ArgumentConstraintError, match="one argument-constraint envelope"
    ):
        _verify(chain, sidecars[:2], root_jwk, {"amount": 30, "currency": "USD"})


@pytest.mark.parametrize(
    ("constraint", "value", "allowed"),
    [
        ({"constraint_type": "exact", "value": 3}, 3, True),
        ({"constraint_type": "exact", "value": 3}, True, False),
        ({"constraint_type": "one_of", "values": ["a", "b"]}, "b", True),
        ({"constraint_type": "not_one_of", "excluded": ["x"]}, "y", True),
        ({"constraint_type": "not_one_of", "excluded": ["x"]}, "x", False),
        (
            {"constraint_type": "contains", "required": ["a", "b"]},
            ["a", "b", "c"],
            True,
        ),
        ({"constraint_type": "contains", "required": ["a", "b"]}, ["a"], False),
        ({"constraint_type": "subset", "allowed": ["a", "b"]}, ["a", "b"], True),
        ({"constraint_type": "subset", "allowed": ["a", "b"]}, ["a", "c"], False),
        (
            {"constraint_type": "range", "min": 2, "max": 4, "min_inclusive": False},
            2,
            False,
        ),
        (
            {"constraint_type": "range", "min": 2, "max": 4, "min_inclusive": False},
            3,
            True,
        ),
        (
            {
                "constraint_type": "all",
                "constraints": [
                    {"constraint_type": "range", "min": 2, "max": 8},
                    {"constraint_type": "not_one_of", "excluded": [5]},
                ],
            },
            5,
            False,
        ),
        (
            {
                "constraint_type": "any",
                "constraints": [
                    {"constraint_type": "exact", "value": "admin"},
                    {"constraint_type": "one_of", "values": ["reader", "writer"]},
                ],
            },
            "writer",
            True,
        ),
    ],
)
def test_supported_constraint_predicates(constraint, value, allowed):
    chain, root_jwk, signers = _fixture()
    tools = [{"tool": {"value": constraint}}] * 3
    sidecars = _sidecar_chain(chain, signers, tools)
    if allowed:
        _verify_tool(chain, sidecars, root_jwk, {"value": value}, "tool")
    else:
        with pytest.raises(ArgumentConstraintError):
            _verify_tool(chain, sidecars, root_jwk, {"value": value}, "tool")


def _verify_tool(chain, sidecars, root_jwk, args, tool_name):
    return verify_argument_constraints_chain(
        chain,
        sidecars,
        trusted_root_keys={"root-kid": root_jwk},
        tool_name=tool_name,
        arguments=args,
    )


@pytest.mark.parametrize(
    "bad",
    [
        {"constraint_type": "future_operator"},
        {"constraint_type": "exact", "value": "x", "typo": True},
        {"constraint_type": "range", "min": True, "max": 5},
        {"constraint_type": "range", "min_inclusive": True},
        {"constraint_type": "all", "constraints": []},
        {"constraint_type": "exact", "value": "x", "optional": "yes"},
    ],
)
def test_malformed_or_unknown_constraints_fail_closed(bad):
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(chain, signers, [{"pay": {"x": bad}}] * 3)
    with pytest.raises(ArgumentConstraintError):
        _verify(chain, sidecars, root_jwk, {"x": "x"})


def test_optional_and_wildcard_argument_map_semantics():
    chain, root_jwk, signers = _fixture()
    parent = {"pay": {"required": {"constraint_type": "exact", "value": "yes"}}}
    optional_child = {"pay": {}}
    sidecars = _sidecar_chain(chain, signers, [parent, parent, optional_child])
    with pytest.raises(ArgumentConstraintError, match="omits required parent"):
        _verify(chain, sidecars, root_jwk, {})

    wildcard_chain = _sidecar_chain(
        chain, signers, [{"pay": {"*": {"constraint_type": "wildcard"}}}] * 3
    )
    _verify(chain, wildcard_chain, root_jwk, {"unlisted": {"nested": [1, 2]}})


def test_child_cannot_reintroduce_omitted_optional_argument_through_wildcard():
    chain, root_jwk, signers = _fixture()
    parent = {
        "pay": {"memo": {"constraint_type": "exact", "value": "ok", "optional": True}}
    }
    child = {"pay": {"*": {"constraint_type": "wildcard"}}}
    sidecars = _sidecar_chain(chain, signers, [parent, child, child])
    with pytest.raises(
        ArgumentConstraintError, match="wildcard re-admits omitted optional"
    ):
        _verify(chain, sidecars, root_jwk, {"memo": "ok"})


def test_empty_argument_map_is_wildcard_and_unknown_tool_is_denied():
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(chain, signers, [{"pay": {}}] * 3)
    _verify(chain, sidecars, root_jwk, {"free_form": True})
    with pytest.raises(ArgumentConstraintError, match="not authorized"):
        verify_argument_constraints_chain(
            chain,
            sidecars,
            trusted_root_keys={"root-kid": root_jwk},
            tool_name="different-tool",
            arguments={},
        )



def test_tool_argument_object_size_is_bounded():
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(chain, signers, [{"tool": {}}] * 3)
    with pytest.raises(ArgumentConstraintError, match="64 KiB"):
        _verify_tool(chain, sidecars, root_jwk, {"large": "x" * (64 * 1024)}, "tool")


def test_constraint_tree_depth_limit_has_an_exact_boundary():
    chain, root_jwk, signers = _fixture()
    valid = {"constraint_type": "exact", "value": "ok"}
    for _ in range(31):
        valid = {"constraint_type": "all", "constraints": [valid]}
    valid_sidecars = _sidecar_chain(chain, signers, [{"tool": {"value": valid}}] * 3)
    _verify_tool(chain, valid_sidecars, root_jwk, {"value": "ok"}, "tool")

    too_deep = {"constraint_type": "exact", "value": "ok"}
    for _ in range(32):
        too_deep = {"constraint_type": "all", "constraints": [too_deep]}
    invalid_sidecars = _sidecar_chain(chain, signers, [{"tool": {"value": too_deep}}] * 3)
    with pytest.raises(ArgumentConstraintError, match="MAX_ARGUMENT_CONSTRAINT_DEPTH"):
        _verify_tool(chain, invalid_sidecars, root_jwk, {"value": "ok"}, "tool")


def test_companion_chain_length_and_encoded_size_are_bounded():
    chain, root_jwk, _signers = _fixture()
    with pytest.raises(ArgumentConstraintError, match="chain length"):
        verify_argument_constraints_chain(
            chain * 6,
            [{}] * 18,
            trusted_root_keys={"root-kid": root_jwk},
            tool_name="tool",
            arguments={},
        )
    too_large = [{"payload": {"blob": "x" * (256 * 1024)}, "signature": "x"}] * len(chain)
    with pytest.raises(ArgumentConstraintError, match="256 KiB"):
        verify_argument_constraints_chain(
            chain,
            too_large,
            trusted_root_keys={"root-kid": root_jwk},
            tool_name="tool",
            arguments={},
        )



def test_integral_float_hop_matches_json_schema_integer_semantics():
    chain, root_jwk, signers = _fixture()
    sidecars = _sidecar_chain(
        chain, signers, [_rules(0, 100), _rules(10, 90), _rules(20, 80)]
    )
    root_payload = dict(sidecars[0]["payload"])
    root_payload["hop"] = 0.0
    sidecars[0] = sign_argument_constraints(root_payload, signers[0])
    for index in range(1, len(sidecars)):
        payload = dict(sidecars[index]["payload"])
        payload["parent_digest"] = argument_constraints_digest(sidecars[index - 1])
        sidecars[index] = sign_argument_constraints(payload, signers[index])

    assert _verify(chain, sidecars, root_jwk, {"amount": 30, "currency": "USD"})


def test_empty_child_map_is_only_accepted_under_parent_wildcard_authority():
    chain, root_jwk, signers = _fixture()
    parent = {"pay": {"*": {"constraint_type": "wildcard"}}}
    empty_child = {"pay": {}}
    sidecars = _sidecar_chain(chain, signers, [parent, empty_child, empty_child])

    _verify(chain, sidecars, root_jwk, {"unlisted": {"nested": ["any", "value"]}})


def test_named_child_narrows_parent_wildcard_for_unlisted_arguments():
    chain, root_jwk, signers = _fixture()
    parent = {"pay": {"*": {"constraint_type": "wildcard"}}}
    child = {"pay": {"reference": {"constraint_type": "exact", "value": "A-1"}}}
    sidecars = _sidecar_chain(chain, signers, [parent, child, child])

    _verify(chain, sidecars, root_jwk, {"reference": "A-1"})
    with pytest.raises(ArgumentConstraintError, match="not admitted by the closed-world map"):
        _verify(chain, sidecars, root_jwk, {"unlisted": "B-2"})


def test_literal_wildcard_key_cannot_encode_a_restrictive_values_predicate():
    chain, root_jwk, signers = _fixture()
    invalid_wildcard = {"pay": {"*": {"values": ["a"]}}}
    sidecars = _sidecar_chain(chain, signers, [invalid_wildcard] * 3)

    with pytest.raises(ArgumentConstraintError):
        _verify(chain, sidecars, root_jwk, {"unlisted": "a"})
