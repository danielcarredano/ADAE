from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from .canonical_json import canonicalize_json, sha256_json


class EvidenceVerificationError(ValueError):
    """An ADAE exported evidence bundle is incomplete or cryptographically invalid."""


def _verify_receipt(item: Mapping[str, Any]) -> dict[str, Any]:
    context = item.get("receipt_context")
    if not isinstance(context, Mapping):
        raise EvidenceVerificationError("receipt_context_missing")
    action_record = context.get("action_record_json")
    parameters = context.get("parameters_json")
    verification = context.get("verification_json")
    digests = context.get("delegation_digests")
    if not all(isinstance(value, Mapping) for value in (action_record, parameters, verification)):
        raise EvidenceVerificationError("receipt_context_schema_invalid")
    action = dict(action_record)
    action_digest = action.pop("action_digest", None)
    if action_digest != context.get("action_digest") or sha256_json(action) != action_digest:
        raise EvidenceVerificationError("action_digest_mismatch")
    if context.get("action_jti") != action.get("jti"):
        raise EvidenceVerificationError("action_jti_mismatch")
    parameters_value = dict(parameters)
    parameters_digest = sha256_json(parameters_value)
    if (
        action.get("parameters") != parameters_value
        or action.get("parameters_digest") != parameters_digest
        or context.get("parameters_digest") != parameters_digest
    ):
        raise EvidenceVerificationError("parameters_digest_mismatch")
    if (
        not isinstance(digests, list)
        or not digests
        or any(not isinstance(digest, str) or not digest for digest in digests)
        or len(digests) != len(set(digests))
        or action.get("delegation_digest") != digests[-1]
    ):
        raise EvidenceVerificationError("delegation_chain_digest_set_invalid")
    verification_value = dict(verification)
    result_json = verification_value.get("result_json")
    if (
        context.get("verification_digest") != sha256_json(verification_value)
        or not isinstance(result_json, Mapping)
        or verification_value.get("result_digest") != sha256_json(dict(result_json))
        or context.get("evidence_digest") != verification_value.get("result_digest")
    ):
        raise EvidenceVerificationError("verification_evidence_digest_mismatch")
    return {
        "action_jti": str(context.get("action_jti")),
        "action_digest": str(action_digest),
        "parameters_digest": parameters_digest,
        "evidence_digest": str(context.get("evidence_digest")),
    }


def _verify_events(events: Any, action_jti: str) -> tuple[int, str | None]:
    if not isinstance(events, list):
        raise EvidenceVerificationError("execution_events_missing")
    previous: str | None = None
    for expected_sequence, item in enumerate(events, start=1):
        if not isinstance(item, Mapping):
            raise EvidenceVerificationError("execution_event_schema_invalid")
        event_json = item.get("event_json")
        canonical = item.get("event_canonical")
        digest = item.get("event_digest")
        sequence = item.get("sequence_id")
        if not isinstance(event_json, Mapping) or not isinstance(canonical, str):
            raise EvidenceVerificationError("execution_event_material_missing")
        canonical_bytes = canonicalize_json(dict(event_json))
        if canonical_bytes.decode("utf-8") != canonical:
            raise EvidenceVerificationError("execution_event_canonicalization_mismatch")
        calculated = hashlib.sha256(canonical_bytes).hexdigest()
        if calculated != digest:
            raise EvidenceVerificationError("execution_event_hash_mismatch")
        if sequence != expected_sequence or event_json.get("sequence_id") != expected_sequence:
            raise EvidenceVerificationError("execution_event_sequence_gap")
        if item.get("previous_event_digest") != previous or event_json.get("previous_event_digest") != previous:
            raise EvidenceVerificationError("execution_event_chain_link_mismatch")
        if event_json.get("action_jti") != action_jti:
            raise EvidenceVerificationError("execution_event_action_binding_mismatch")
        if event_json.get("event_type") != item.get("event_type"):
            raise EvidenceVerificationError("execution_event_type_mismatch")
        previous = str(digest)
    return len(events), previous


def verify_execution_evidence_bundle(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Verify SHA-256/JCS receipt context, attempt identity, and event-chain evidence.

    This is deliberately a standalone verifier: it does not need ADAE credentials,
    a database connection, a network call, or a trusted ADAE server.
    """
    if not isinstance(bundle, Mapping):
        raise EvidenceVerificationError("bundle_not_an_object")
    profile = bundle.get("profile")
    if profile == "adae-enterprise-demo-evidence/1":
        supplied = bundle.get("bundle_digest")
        material = dict(bundle)
        material.pop("bundle_digest", None)
        if supplied != sha256_json(material):
            raise EvidenceVerificationError("bundle_digest_mismatch")
        receipts = bundle.get("receipts")
    elif profile == "adae-execution-evidence/1":
        receipts = [{
            "receipt_context": bundle.get("receipt_context"),
            "attempt": bundle.get("attempt"),
            "events": bundle.get("events"),
        }]
    else:
        raise EvidenceVerificationError("unsupported_evidence_profile")
    if not isinstance(receipts, list) or not receipts:
        raise EvidenceVerificationError("bundle_contains_no_receipts")
    verified: list[dict[str, Any]] = []
    for item in receipts:
        if not isinstance(item, Mapping):
            raise EvidenceVerificationError("receipt_entry_not_an_object")
        receipt = _verify_receipt(item)
        event_count, head = _verify_events(item.get("events"), receipt["action_jti"])
        attempt = item.get("attempt")
        if attempt is not None:
            if not isinstance(attempt, Mapping):
                raise EvidenceVerificationError("execution_attempt_schema_invalid")
            if (
                attempt.get("action_jti") != receipt["action_jti"]
                or attempt.get("action_digest") != receipt["action_digest"]
                or not isinstance(attempt.get("status"), str)
                or attempt.get("status") not in {"claimed", "succeeded", "failed", "indeterminate"}
            ):
                raise EvidenceVerificationError("execution_attempt_receipt_binding_mismatch")
            if event_count < 1 or head is None:
                raise EvidenceVerificationError("execution_attempt_has_no_claim_event")
            if attempt.get("status") != "claimed":
                if event_count < 2:
                    raise EvidenceVerificationError("terminal_attempt_missing_completion_event")
                result_json = attempt.get("result_json")
                result_digest = attempt.get("result_digest")
                terminal_event = item["events"][-1]
                if (
                    not isinstance(result_json, Mapping)
                    or result_digest != sha256_json(dict(result_json))
                    or terminal_event.get("event_type") != attempt.get("status")
                    or terminal_event["event_json"].get("result_digest") != result_digest
                ):
                    raise EvidenceVerificationError("execution_result_digest_or_terminal_event_mismatch")
        verified.append({**receipt, "event_count": event_count, "event_chain_head": head})
    revocations = bundle.get("revocation_events", [])
    revocation_count = 0
    if revocations:
        if not isinstance(revocations, list):
            raise EvidenceVerificationError("revocation_events_schema_invalid")
        previous = None
        for expected_sequence, item in enumerate(revocations, start=1):
            event = item.get("event_json") if isinstance(item, Mapping) else None
            canonical = item.get("event_canonical") if isinstance(item, Mapping) else None
            digest = item.get("event_digest") if isinstance(item, Mapping) else None
            if not isinstance(event, Mapping) or not isinstance(canonical, str):
                raise EvidenceVerificationError("revocation_event_material_missing")
            canonical_bytes = canonicalize_json(dict(event))
            if canonical_bytes.decode("utf-8") != canonical or hashlib.sha256(canonical_bytes).hexdigest() != digest:
                raise EvidenceVerificationError("revocation_event_hash_mismatch")
            if event.get("sequence_id") != expected_sequence or event.get("previous_event_digest") != previous:
                raise EvidenceVerificationError("revocation_event_chain_mismatch")
            previous = digest
            revocation_count += 1
    demonstration_events = bundle.get("demonstration_events", [])
    if demonstration_events:
        count, _ = _verify_events(demonstration_events, str(bundle.get("tenant_id")))
    else:
        count = 0
    return {
        "valid": True,
        "profile": str(profile),
        "tenant_id": str(bundle.get("tenant_id")),
        "verified_receipts": verified,
        "receipt_count": len(verified),
        "revocation_event_count": revocation_count,
        "demonstration_event_count": count,
        "verification_method": "RFC 8785 JCS + SHA-256; no network or ADAE credentials required",
    }
