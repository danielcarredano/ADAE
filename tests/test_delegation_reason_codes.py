# SPDX-License-Identifier: Apache-2.0
"""Machine-readable delegation reason codes and the ezell-01 mapping file.

The split codes refine the profile section 8 codes. They do not change any
decision or the first blocking check. These tests pin the code each vector
emits, check that every code the verifier can emit has a mapping row, and
check that each row agrees with Table 3 of
draft-ezell-wimse-delegation-interop-profile-01.
"""
from __future__ import annotations

import ast
import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger import delegation
from ada_ledger.delegation import (
    REASON_CODE_CATEGORIES,
    DelegationChainError,
    delegation_digest,
    sign_delegation,
    verify_delegation_chain,
)
from adae_conformance.delegation_chain_v1 import build_delegation_chain_probes

ROOT = Path(__file__).resolve().parents[1]
MAPPING = json.loads((ROOT / "docs/interop/wimse-ezell-01-mapping.json").read_text(encoding="utf-8"))
ROWS = {row["adae_code"]: row for row in MAPPING["rows"]}

# Section 8 codes of protocol-profile-adae-delegation-v1.md.
SECTION_8_CODES = {
    "chain_malformed", "chain_too_long", "envelope_malformed", "unsupported_version",
    "field_invalid", "hop_mismatch", "parent_binding_mismatch", "root_issuer_mismatch",
    "root_key_untrusted", "issuer_not_parent_delegatee", "signer_not_delegated_key",
    "key_invalid", "signature_invalid", "duplicate_id", "principal_cycle",
    "outside_validity", "not_authorized", "attenuation_violation",
}

# Table 3 of the draft: reason code -> (HTTP status, outcome class, retry).
DRAFT_TABLE_3 = {
    "invalid_delegation_chain": (400, "policy", "No"),
    "missing_idempotency_key": (400, "policy", "No"),
    "missing_action_id": (400, "policy", "No"),
    "unsupported_authorization_detail": (400, "policy", "No"),
    "unsupported_constraint": (400, "policy", "No"),
    "invalid_dpop": (401, "policy", "Re-auth"),
    "invalid_ath": (401, "policy", "Re-auth"),
    "invalid_issuer": (401, "policy", "Re-auth"),
    "token_not_yet_valid": (401, "policy", "Wait"),
    "token_expired": (401, "policy", "Re-auth"),
    "revoked": (401, "policy", "No"),
    "scope_widened": (403, "policy", "No"),
    "action_unauthorized": (403, "policy", "No"),
    "unsafe_constraint_translation": (403, "policy", "No"),
    "validity_widened": (403, "policy", "No"),
    "depth_exceeded": (403, "policy", "No"),
    "redelegation_disallowed": (403, "policy", "No"),
    "invalid_audience": (403, "policy", "No"),
    "invalid_parent_hash": (403, "policy", "No"),
    "grant_replayed": (403, "policy", "No"),
    "reauth_required": (403, "policy", "New grant"),
    "action_conflict": (409, "policy", "No"),
    "idempotency_key_reused": (409, "policy", "No"),
    "operation_in_flight": (409, "availability", "Poll"),
    "action_in_flight": (409, "availability", "Poll"),
    "header_too_large": (431, "policy", "No"),
    "reconciliation_unavailable": (503, "availability", "Yes"),
    "revocation_unreachable": (503, "availability", "Yes"),
    "revocation_stale": (503, "availability", "Yes"),
    "status_unknown": (503, "availability", "Yes"),
    "unenforceable_constraint": (503, "could_not_verify", "Yes"),
}

# Fine code each published vector emits. The category is the old section 8 code.
CORPUS_CODES = {
    "DEL-003": "signature_verification_failed",
    "DEL-004": "signature_verification_failed",
    "DEL-005": "root_issuer_mismatch",
    "DEL-006": "parent_binding_mismatch",
    "DEL-007": "signature_verification_failed",
    "DEL-008": "signature_verification_failed",
    "DEL-009": "actions_widened",
    "DEL-010": "resources_widened",
    "DEL-011": "audience_widened",
    "DEL-012": "validity_widened",
    "DEL-013": "validity_widened",
    "DEL-014": "hop_ceiling_widened",
    "DEL-015": "call_ceiling_widened",
    "DEL-016": "spend_ceiling_widened",
    "DEL-017": "currency_changed",
    "DEL-018": "audience_not_authorized",
    "DEL-019": "action_not_authorized",
    "DEL-020": "resource_not_authorized",
    "DEL-021": "duplicate_id",
    "DEL-022": "principal_cycle",
    "DEL-023": "expired",
    "DEL-024": "not_yet_valid",
    "DEL-025": "unsupported_version",
    "DEL-026": "envelope_malformed",
    "DEL-027": "key_invalid",
    "DEL-028": "field_duplicate_value",
    "DEL-029": "chain_too_long",
}

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
NOW_EPOCH = int(NOW.timestamp())
EMITTED: set[str] = set()


def _code_literals_in_source() -> set[str]:
    tree = ast.parse(Path(delegation.__file__).read_text(encoding="utf-8"))
    codes: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None)
        if name == "DelegationChainError":
            for keyword in node.keywords:
                if keyword.arg == "code":
                    if isinstance(keyword.value, ast.Constant):
                        codes.add(keyword.value.value)
                    else:
                        assert isinstance(keyword.value, ast.Name) and keyword.value.id == "code"
        elif name == "_decode":
            assert len(node.args) == 3 and isinstance(node.args[2], ast.Constant), ast.unparse(node)
            codes.add(node.args[2].value)
    return codes


def test_every_raise_in_the_verifier_carries_a_code():
    tree = ast.parse(Path(delegation.__file__).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "DelegationChainError":
            assert any(k.arg == "code" for k in node.keywords), ast.unparse(node)


def test_every_code_in_source_is_registered_and_mapped():
    literals = _code_literals_in_source()
    assert literals == set(REASON_CODE_CATEGORIES)
    assert set(ROWS) == set(REASON_CODE_CATEGORIES)
    assert len(ROWS) == len(MAPPING["rows"])


def test_categories_are_the_section_8_codes():
    assert set(REASON_CODE_CATEGORIES.values()) == SECTION_8_CODES
    for code, category in REASON_CODE_CATEGORIES.items():
        assert ROWS[code]["adae_category"] == category, code


# Retry values the draft author clarified for -02 (author correspondence
# 2026-12-22). Table 3 of -01 still says Re-auth.
AUTHOR_CLARIFIED_RETRY = {"invalid_issuer": "New chain"}


def test_author_clarifications_are_recorded():
    block = MAPPING["author_clarifications"]
    assert block["status"] == "author clarified, pending -02"
    assert "2026-12-22" in block["source"]
    topics = {item["topic"] for item in block["items"]}
    assert topics == {
        "sub mismatch across hops",
        "unrecognized constraint key",
        "status_unknown vs revocation_stale",
        "invalid_issuer retry",
    }


def test_mapping_rows_agree_with_draft_table_3():
    assert set(MAPPING["mapping_values"]) == {"clean", "partial", "none"}
    for code, row in ROWS.items():
        assert row["mapping"] in MAPPING["mapping_values"], code
        assert isinstance(row["precedence_differs"], bool), code
        assert row["note"], code
        draft = row["draft_reason_code"]
        if row["mapping"] == "none":
            assert draft is None, code
            assert row["http_status"] is None and row["error_urn"] is None, code
            assert row["outcome_class"] is None and row["retry"] is None, code
            continue
        status, outcome_class, retry = DRAFT_TABLE_3[draft]
        assert row["http_status"] == status, code
        assert row["outcome_class"] == outcome_class, code
        if draft in AUTHOR_CLARIFIED_RETRY:
            # Author correspondence 2026-12-22: stated intent for -02.
            assert row["draft_01_retry"] == retry, code
            assert row["retry"] == AUTHOR_CLARIFIED_RETRY[draft], code
        else:
            assert "draft_01_retry" not in row, code
            assert row["retry"] == retry, code
        assert row["error_urn"] == "urn:ietf:params:wimse:error:" + draft.replace("_", "-"), code


def test_unregistered_code_is_refused():
    with pytest.raises(ValueError, match="unregistered"):
        DelegationChainError("x", code="not_a_code")
    legacy = DelegationChainError("message only")
    assert legacy.code is None and legacy.category is None and str(legacy) == "message only"


def _verify_input(request_input: dict[str, Any]) -> DelegationChainError | None:
    data = json.loads(json.dumps(request_input))
    data["now"] = datetime.fromisoformat(data["now"])
    try:
        verify_delegation_chain(data.pop("chain"), **data)
    except DelegationChainError as exc:
        return exc
    return None


@pytest.mark.parametrize("probe", build_delegation_chain_probes(), ids=lambda probe: probe.case_id)
def test_corpus_vectors_emit_the_pinned_code(probe):
    error = _verify_input(probe.request["input"])
    expected = CORPUS_CODES.get(probe.case_id)
    if expected is None:
        assert error is None, probe.case_id
        return
    assert error is not None and error.code == expected, probe.case_id
    assert error.category == REASON_CODE_CATEGORIES[expected]
    assert expected in ROWS
    EMITTED.add(error.code)


def _jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}


def _payload(delegatee_key: dict[str, str], issuer: str, issuer_kid: str, delegatee: str,
             hop: int, parent_digest: str | None) -> dict[str, Any]:
    return {
        "version": "adae-delegation/1", "id": f"node-{hop}", "root_id": "root-1",
        "parent_digest": parent_digest, "hop": hop, "issuer": issuer,
        "issuer_key_id": issuer_kid, "delegatee": delegatee,
        "audience": ["payments-api"], "actions": ["payment:read"],
        "resources": ["account:123"], "not_before": NOW_EPOCH - 100,
        "expires_at": NOW_EPOCH + 3600, "max_hops": 4, "max_calls": 10,
        "max_spend_minor": 1000, "currency": "USD", "delegatee_signing_key": delegatee_key,
    }


KEYS = {name: Ed25519PrivateKey.generate() for name in ("root", "a", "b", "other")}
ROOT_JWK = _jwk(KEYS["root"], "root-key")


def _root(**changes: Any) -> dict[str, Any]:
    payload = _payload(_jwk(KEYS["a"], "a-key"), "org:acme", "root-key", "agent:a", 0, None)
    return sign_delegation({**payload, **changes}, KEYS["root"])


def _child(root: dict[str, Any], **changes: Any) -> dict[str, Any]:
    payload = _payload(_jwk(KEYS["b"], "b-key"), "agent:a", "a-key", "agent:b", 1, delegation_digest(root))
    return sign_delegation({**payload, **changes}, KEYS["a"])


def _run(chain: Any, **request: Any) -> DelegationChainError | None:
    arguments = {
        "trusted_root_keys": {"root-key": ROOT_JWK}, "expected_root_issuer": "org:acme",
        "expected_audience": "payments-api", "required_action": "payment:read",
        "required_resource": "account:123", "now": NOW,
    }
    arguments.update(request)
    try:
        verify_delegation_chain(chain, **arguments)
    except DelegationChainError as exc:
        return exc
    return None


def _two_hop(**child_changes: Any) -> list[dict[str, Any]]:
    root = _root()
    return [root, _child(root, **child_changes)]


def _bad_signature_encoding() -> list[dict[str, Any]]:
    root = _root()
    return [{"payload": root["payload"], "signature": root["signature"] + "A"}]


def _wrong_signer() -> list[dict[str, Any]]:
    root = _root()
    return [sign_delegation(root["payload"], KEYS["other"])]


def _wrong_child_issuer() -> list[dict[str, Any]]:
    root = _root()
    return [root, _child(root, issuer="agent:z")]


def _wrong_child_signer_kid() -> list[dict[str, Any]]:
    root = _root()
    return [root, _child(root, issuer_key_id="z-key")]


TARGETED = [
    ("chain_malformed", list, {}),
    ("envelope_malformed", lambda: [{"payload": _root()["payload"]}], {}),
    ("field_invalid_identity", lambda: [_root(delegatee="")], {}),
    ("field_invalid_currency", lambda: [_root(currency="usd")], {}),
    ("field_invalid_set", lambda: [_root(audience=[])], {}),
    ("field_duplicate_value", lambda: [_root(resources=["account:123", "account:123"])], {}),
    ("field_invalid_integer", lambda: [_root(max_calls=-1)], {}),
    ("hop_mismatch", lambda: [_root(hop=1)], {}),
    ("parent_binding_mismatch", lambda: [_root(parent_digest="0" * 64)], {}),
    ("root_key_untrusted", lambda: [_root(issuer_key_id="unknown-key")], {}),
    ("issuer_not_parent_delegatee", _wrong_child_issuer, {}),
    ("signer_not_delegated_key", _wrong_child_signer_kid, {}),
    ("signature_encoding_invalid", _bad_signature_encoding, {}),
    ("signature_verification_failed", _wrong_signer, {}),
    ("key_invalid", lambda: [_root(delegatee_signing_key={**_jwk(KEYS["a"], "a-key"), "d": "x"})], {}),
    ("validity_window_empty", lambda: [_root(not_before=NOW_EPOCH + 10, expires_at=NOW_EPOCH + 10)], {}),
    ("not_yet_valid", lambda: [_root(not_before=NOW_EPOCH + 10)], {}),
    ("expired", lambda: [_root(expires_at=NOW_EPOCH)], {}),
    ("hop_exceeds_max_hops", lambda: _two_hop(max_hops=0), {}),
    ("audience_not_authorized", lambda: [_root()], {"expected_audience": "admin-api"}),
    ("action_not_authorized", lambda: [_root()], {"required_action": "payment:create"}),
    ("resource_not_authorized", lambda: [_root()], {"required_resource": "account:999"}),
]


@pytest.mark.parametrize(("code", "build", "request_changes"), TARGETED, ids=[t[0] for t in TARGETED])
def test_targeted_input_emits_the_split_code(code, build, request_changes):
    error = _run(build(), **request_changes)
    assert error is not None
    assert error.code == code
    assert error.category == REASON_CODE_CATEGORIES[code]
    assert code in ROWS
    EMITTED.add(error.code)


def test_split_codes_keep_the_section_8_message():
    expired = _run([_root(expires_at=NOW_EPOCH)])
    early = _run([_root(not_before=NOW_EPOCH + 10)])
    assert str(expired) == str(early) == "delegation is outside its validity interval"
    action = _run([_root()], required_action="payment:create")
    assert str(action) == "delegation does not authorize this hop, audience, or action"


def test_valid_two_hop_chain_still_verifies():
    assert _run(_two_hop()) is None


def test_every_registered_code_was_emitted():
    """Runs last in this module. Every registered code is reachable and mapped."""
    if len(EMITTED) < len(CORPUS_CODES) // 2:
        pytest.skip("run the whole module to collect emitted codes")
    assert EMITTED == set(REASON_CODE_CATEGORIES)
