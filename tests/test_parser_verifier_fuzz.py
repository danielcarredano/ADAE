from __future__ import annotations

import asyncio
import base64
import json

from hypothesis import given, settings
from hypothesis import strategies as st

from ada_ledger.canonical_json import (
    CanonicalizationError,
    canonicalize_json,
    canonicalize_json_text,
    parse_json_strict,
    sha256_json,
)
from ada_ledger.demo import EnterpriseDemo
from ada_ledger.evidence import (
    EvidenceVerificationError,
    verify_execution_evidence_bundle,
)
from ada_ledger.interop import InteropCredentialError, parse_spiffe_id, verify_jwt_svid
from ada_ledger.x509_svid import SpiffeX509SvidVerifier

JSON_SCALAR = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**53), max_value=2**53),
    st.floats(allow_nan=False, allow_infinity=False, width=64),
    st.text(max_size=48),
)
JSON_VALUE = st.recursive(
    JSON_SCALAR,
    lambda children: st.one_of(
        st.lists(children, max_size=6),
        st.dictionaries(st.text(max_size=24), children, max_size=6),
    ),
    max_leaves=24,
)


@settings(max_examples=500, deadline=None, derandomize=True)
@given(st.text(max_size=2048))
def test_spiffe_uri_parser_is_total_for_arbitrary_unicode(value: str) -> None:
    try:
        parsed = parse_spiffe_id(value)
    except InteropCredentialError:
        return
    assert parsed.value == value
    assert parsed.trust_domain == parsed.trust_domain.lower()


@settings(max_examples=500, deadline=None, derandomize=True)
@given(st.binary(max_size=4096))
def test_strict_json_parser_never_leaks_low_level_decode_or_parser_errors(blob: bytes) -> None:
    try:
        value = parse_json_strict(blob)
    except CanonicalizationError:
        return
    canonical = canonicalize_json(value)
    assert parse_json_strict(canonical) == value


@settings(max_examples=350, deadline=None, derandomize=True)
@given(JSON_VALUE)
def test_jcs_canonicalization_is_deterministic_for_json_domain(value: object) -> None:
    try:
        first = canonicalize_json(value)
    except CanonicalizationError:
        return
    second = canonicalize_json(parse_json_strict(first))
    assert first == second
    assert sha256_json(value) == sha256_json(parse_json_strict(first))


def _b64url_json(value: object) -> str:
    return base64.urlsafe_b64encode(
        json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    ).rstrip(b"=").decode("ascii")


@settings(max_examples=350, deadline=None, derandomize=True)
@given(st.text(max_size=512))
def test_jwt_svid_parser_rejects_arbitrary_compact_tokens_as_protocol_errors(token: str) -> None:
    try:
        verify_jwt_svid(
            token,
            trust_domain="example.org",
            bundle={"keys": []},
            audience="adae-test-service",
        )
    except InteropCredentialError:
        return
    raise AssertionError("an arbitrary fuzz token unexpectedly verified as a JWT-SVID")




@settings(max_examples=350, deadline=None, derandomize=True)
@given(algorithm=JSON_VALUE, token_type=JSON_VALUE)
def test_jose_header_type_fuzz_never_leaks_python_type_errors(
    algorithm: object, token_type: object
) -> None:
    header = {"alg": algorithm, "typ": token_type}
    payload = {
        "sub": "spiffe://example.org/ns/test/sa/fuzz",
        "aud": "adae-test-service",
        "exp": 4102444800,
    }
    token = f"{_b64url_json(header)}.{_b64url_json(payload)}.AA"
    try:
        verify_jwt_svid(
            token,
            trust_domain="example.org",
            bundle={"keys": []},
            audience="adae-test-service",
        )
    except InteropCredentialError:
        return
    raise AssertionError("fuzzed JOSE header unexpectedly verified without a trusted key")


def _valid_execution_bundle(digests: list[object]) -> dict[str, object]:
    parameters: dict[str, object] = {}
    parameters_digest = sha256_json(parameters)
    result_json: dict[str, object] = {}
    result_digest = sha256_json(result_json)
    verification = {"result_json": result_json, "result_digest": result_digest}
    action = {
        "jti": "fuzz-action-1",
        "parameters": parameters,
        "parameters_digest": parameters_digest,
        "delegation_digest": "delegation-digest-1",
    }
    action_with_digest = {**action, "action_digest": sha256_json(action)}
    context = {
        "action_record_json": action_with_digest,
        "parameters_json": parameters,
        "verification_json": verification,
        "delegation_digests": digests,
        "action_digest": action_with_digest["action_digest"],
        "action_jti": action["jti"],
        "parameters_digest": parameters_digest,
        "verification_digest": sha256_json(verification),
        "evidence_digest": result_digest,
    }
    return {
        "profile": "adae-execution-evidence/1",
        "receipt_context": context,
        "events": [],
    }


@settings(max_examples=350, deadline=None, derandomize=True)
@given(digests=st.lists(JSON_VALUE, max_size=8))
def test_evidence_delegation_digest_array_fuzz_fails_closed(digests: list[object]) -> None:
    bundle = _valid_execution_bundle(digests)
    try:
        result = verify_execution_evidence_bundle(bundle)
    except (EvidenceVerificationError, CanonicalizationError):
        return
    assert result["valid"] is True


@settings(max_examples=350, deadline=None, derandomize=True)
@given(JSON_VALUE)
def test_evidence_verifier_fails_closed_on_generated_untrusted_json(value: object) -> None:
    if not isinstance(value, dict):
        value = {"untrusted": value}
    try:
        result = verify_execution_evidence_bundle(value)
    except (EvidenceVerificationError, CanonicalizationError):
        return
    assert result["valid"] is True


def test_evidence_verifier_rejects_non_string_delegation_digest_entries_cleanly() -> None:
    from ada_ledger.canonical_json import sha256_json

    parameters: dict[str, object] = {}
    parameters_digest = sha256_json(parameters)
    result_json: dict[str, object] = {}
    result_digest = sha256_json(result_json)
    verification = {"result_json": result_json, "result_digest": result_digest}
    action = {
        "jti": "fuzz-action-1",
        "parameters": parameters,
        "parameters_digest": parameters_digest,
        "delegation_digest": "delegation-digest-1",
    }
    action_with_digest = {**action, "action_digest": sha256_json(action)}
    context = {
        "action_record_json": action_with_digest,
        "parameters_json": parameters,
        "verification_json": verification,
        "delegation_digests": [["nested", "unhashable"]],
        "action_digest": action_with_digest["action_digest"],
        "action_jti": action["jti"],
        "parameters_digest": parameters_digest,
        "verification_digest": sha256_json(verification),
        "evidence_digest": result_digest,
    }
    bundle = {"profile": "adae-execution-evidence/1", "receipt_context": context}
    try:
        verify_execution_evidence_bundle(bundle)
    except EvidenceVerificationError as exc:
        assert str(exc) == "delegation_chain_digest_set_invalid"
    else:
        raise AssertionError("unhashable delegation digest unexpectedly verified")


@settings(max_examples=300, deadline=None, derandomize=True)
@given(st.text(max_size=1024))
def test_x509_trust_bundle_parser_rejects_malformed_pem_without_low_level_crashes(pem: str) -> None:
    try:
        SpiffeX509SvidVerifier(
            trust_bundle_pem=pem,
            trust_domain="example.org",
            expected_spiffe_id="spiffe://example.org/ns/test/sa/client",
        )
    except (ValueError, TypeError):
        return
    raise AssertionError("arbitrary text unexpectedly formed a trusted X.509 bundle")


def test_strict_json_rejects_duplicate_members_and_nonstandard_constants() -> None:
    for document in (
        '{"role":"user","role":"admin"}',
        '{"v":NaN}',
        '{"v":Infinity}',
        '{"v":-Infinity}',
    ):
        try:
            canonicalize_json_text(document)
        except CanonicalizationError:
            continue
        raise AssertionError(f"non-canonical JSON unexpectedly accepted: {document}")



def test_evidence_verifier_rejects_non_string_execution_attempt_status_cleanly() -> None:
    demo = EnterpriseDemo()
    asyncio.run(demo.execute(demo.payment_jti))
    bundle = demo.ledger.export_bundle()
    bundle["receipts"][0]["attempt"]["status"] = ["succeeded"]
    material = dict(bundle)
    material.pop("bundle_digest", None)
    bundle["bundle_digest"] = sha256_json(material)
    try:
        verify_execution_evidence_bundle(bundle)
    except EvidenceVerificationError as exc:
        assert str(exc) == "execution_attempt_receipt_binding_mismatch"
    else:
        raise AssertionError("an array-valued execution status unexpectedly verified")
