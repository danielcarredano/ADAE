from __future__ import annotations

"""ADAE's optional local reference adapters for the open conformance runner."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from ada_ledger.binding import CrossLayerBindingError, verify_cross_layer_binding
from ada_ledger.canonical_json import CanonicalizationError, parse_json_strict
from ada_ledger.delegation import (
    DelegationChainError,
    UnenforceableConstraintError,
    delegation_digest,
    verify_delegation_chain,
)
from ada_ledger.interop import (
    InteropCredentialError,
    VerifiedSpiffeJwtSvid,
    parse_spiffe_id,
    verify_jwt_svid,
)
from ada_ledger.revocation_authority import (
    RevocationScopeError,
    verify_revocation_request,
)
from ada_ledger.revocation_delivery import (
    RevocationDeliveryError,
    RevocationFreshnessStatus,
    verify_revocation_ack_jws,
    verify_revocation_epoch_chain,
)
from ada_ledger.trust import (
    TrustAnchorJwsError,
    TrustAnchorProofError,
    verify_revocation_jws,
)


class ReferenceSpiffeTarget:
    """ADAE's in-process reference JWT-SVID verifier."""

    name = "ADAE local SPIFFE JWT-SVID verifier"

    def evaluate(self, request: Mapping[str, Any]) -> Mapping[str, Any]:
        if request.get("operation") != "verify_jwt_svid":
            return {"decision": "error", "reason_code": "unsupported_operation"}
        values = request.get("input")
        if not isinstance(values, Mapping):
            return {"decision": "error", "reason_code": "invalid_probe"}
        try:
            result = verify_jwt_svid(
                values.get("token"),
                trust_domain=values.get("trust_domain"),
                bundle=values.get("bundle"),
                audience=values.get("audience"),
            )
        except (InteropCredentialError, TypeError, ValueError):
            return {"decision": "reject", "reason_code": "credential_rejected"}
        return {
            "decision": "accept",
            "identity": result.spiffe_id.value,
            "audience": list(result.audience),
        }


class InMemoryCeilingLedger:
    """A per-request ledger that charges every hop's call and spend ceiling.

    The conformance reference target builds a fresh ledger for each vector.
    It charges one call and the requested spend against every hop. A hop
    whose ceiling would be exceeded fails closed. Nothing is charged unless
    every hop has room. This keeps the target from accepting a chain whose
    ceilings nothing enforces.
    """

    def __init__(self) -> None:
        self._calls: dict[str, int] = {}
        self._spend: dict[str, int] = {}

    def charge(
        self,
        chain: Sequence[Mapping[str, Any]],
        *,
        calls: int = 1,
        spend_minor: int = 0,
    ) -> None:
        if isinstance(calls, bool) or not isinstance(calls, int) or calls < 1:
            raise ValueError("calls must be a positive integer")
        if isinstance(spend_minor, bool) or not isinstance(spend_minor, int) or spend_minor < 0:
            raise ValueError("spend_minor must be a non-negative integer")
        pending: list[tuple[str, int, int]] = []
        for envelope in chain:
            payload = envelope["payload"]
            digest = delegation_digest(envelope)
            used_calls = self._calls.get(digest, 0) + calls
            used_spend = self._spend.get(digest, 0) + spend_minor
            if used_calls > payload["max_calls"]:
                raise DelegationChainError("call ceiling exceeded")
            if used_spend > payload["max_spend_minor"]:
                raise DelegationChainError("spend ceiling exceeded")
            pending.append((digest, used_calls, used_spend))
        for digest, used_calls, used_spend in pending:
            self._calls[digest] = used_calls
            self._spend[digest] = used_spend


class ReferenceDelegationTarget:
    """ADAE's in-process signed delegation-chain verifier.

    The target enforces call and spend ceilings with a fresh in-memory ledger
    per vector. It therefore verifies with the default ledger-backed mode. A
    stateless verifier without a ledger must pass ``stateless=True`` and
    reject with unenforceable_constraint instead.
    """

    name = "ADAE local delegation-chain verifier"

    def evaluate(self, request: Mapping[str, Any]) -> Mapping[str, Any]:
        if request.get("operation") != "verify_delegation_chain":
            return {"decision": "error", "reason_code": "unsupported_operation"}
        values = request.get("input")
        if not isinstance(values, Mapping):
            return {"decision": "error", "reason_code": "invalid_probe"}
        ledger = InMemoryCeilingLedger()
        try:
            now_value = values["now"]
            if not isinstance(now_value, str):
                raise TypeError("now must be an ISO-8601 timestamp")
            now = datetime.fromisoformat(now_value)
            if "chain_json" in values:
                # Raw JSON text lets a probe carry a duplicate member. A parsed
                # mapping cannot hold one, so the strict parser must see the text.
                if "chain" in values or not isinstance(values["chain_json"], str):
                    raise TypeError("chain_json must be the only chain input and must be text")
                chain = parse_json_strict(values["chain_json"])
            else:
                chain = values["chain"]
            verify_delegation_chain(
                chain,
                trusted_root_keys=values["trusted_root_keys"],
                expected_root_issuer=values["expected_root_issuer"],
                expected_audience=values["expected_audience"],
                required_action=values["required_action"],
                required_resource=values["required_resource"],
                now=now,
                max_chain_length=values["max_chain_length"],
            )
            # The chain is verified. The ledger now charges this request
            # against every hop. A ceiling it cannot meet fails closed.
            ledger.charge(chain)
        except UnenforceableConstraintError:
            return {"decision": "reject", "reason_code": "unenforceable_constraint"}
        except (CanonicalizationError, DelegationChainError, KeyError, OverflowError, TypeError, ValueError):
            return {"decision": "reject", "reason_code": "delegation_rejected"}
        return {"decision": "accept"}


class ReferenceCrossLayerTarget:
    """ADAE's in-process cross-layer workload/application binding verifier."""

    name = "ADAE local cross-layer binding verifier"

    def evaluate(self, request: Mapping[str, Any]) -> Mapping[str, Any]:
        if request.get("operation") != "verify_cross_layer_binding":
            return {"decision": "error", "reason_code": "unsupported_operation"}
        values = request.get("input")
        if not isinstance(values, Mapping):
            return {"decision": "error", "reason_code": "invalid_probe"}
        try:
            svid = values["verified_svid"]
            if not isinstance(svid, Mapping):
                raise TypeError("verified_svid must be a test adapter mapping")
            subject = parse_spiffe_id(svid["subject"])
            expires_at = datetime.fromisoformat(svid["expires_at"])
            audience = svid["audience"]
            if not isinstance(audience, list) or any(not isinstance(item, str) for item in audience):
                raise TypeError("SVID audience must be a string list")
            verified_svid = VerifiedSpiffeJwtSvid(
                spiffe_id=subject,
                audience=tuple(audience),
                expires_at=expires_at,
                key_id=svid.get("key_id"),
                algorithm=svid["algorithm"],
                jwt_id=svid.get("jwt_id"),
                claims={"sub": subject.value},
            )
            now_value = values["now"]
            if not isinstance(now_value, str):
                raise TypeError("now must be an ISO-8601 timestamp")
            now = datetime.fromisoformat(now_value)
            verify_cross_layer_binding(
                transport_peer_spiffe_id=values["transport_peer_spiffe_id"],
                transport_connection_id=values["transport_connection_id"],
                verified_svid=verified_svid,
                expected_svid_audience=values["expected_svid_audience"],
                delegation_chain=values["delegation_chain"],
                trusted_root_keys=values["trusted_root_keys"],
                expected_root_issuer=values["expected_root_issuer"],
                application_audience=values["application_audience"],
                action=values["action"],
                resource=values["resource"],
                relay_policy=values["relay_policy"],
                relay_policy_id=values["relay_policy_id"],
                relay_policy_version=values["relay_policy_version"],
                now=now,
            )
        except (CrossLayerBindingError, DelegationChainError, KeyError, OverflowError, TypeError, ValueError):
            return {"decision": "reject", "reason_code": "cross_layer_binding_rejected"}
        return {"decision": "accept"}



class ReferenceRevocationTarget:
    """ADAE's in-process signed acknowledgement and watermark freshness verifier."""

    name = "ADAE local revocation freshness verifier"

    def evaluate(self, request: Mapping[str, Any]) -> Mapping[str, Any]:
        operation = request.get("operation")
        values = request.get("input")
        if not isinstance(values, Mapping):
            return {"decision": "error", "reason_code": "invalid_probe"}
        try:
            if operation == "verify_revocation_epoch_chain":
                verified_chain = verify_revocation_epoch_chain(
                    tenant_id=values["tenant_id"], epochs=values["epochs"], events=values["events"]
                )
                return {
                    "decision": "accept", "current_epoch": verified_chain.current_epoch,
                    "head_digest": verified_chain.head_digest, "chain_digest": verified_chain.chain_digest,
                }
            now_value = values["now"]
            if not isinstance(now_value, str):
                raise TypeError("now must be an ISO-8601 timestamp")
            now = datetime.fromisoformat(now_value)
            if operation == "verify_revocation_request":
                verified = verify_revocation_request(
                    values["compact_jws"],
                    tenant_id=values["tenant_id"],
                    tenant_authority_keys=values.get("tenant_authority_keys"),
                    tenant_authority_subjects=values.get("tenant_authority_subjects"),
                    scope_chain=values.get("scope_chain"),
                    trusted_root_keys=values.get("trusted_root_keys"),
                    now=now,
                )
                return {"decision": "accept", "authority": verified.authority, "scope_hop": verified.scope_hop}
            elif operation == "verify_revocation_event":
                effective_at = values["effective_at"]
                if isinstance(effective_at, bool) or not isinstance(effective_at, int):
                    raise TypeError("effective_at must be an integer Unix timestamp")
                verify_revocation_jws(
                    values["compact_jws"],
                    authority_public_jwk=values["authority_public_jwk"],
                    authority_key_id=values["authority_key_id"],
                    authority_subject=values["authority_subject"],
                    tenant_id=values["tenant_id"],
                    subject_digest=values["subject_digest"],
                    reason_code=values["reason_code"],
                    subject_type=values["subject_type"],
                    effective_at=datetime.fromtimestamp(effective_at, UTC),
                    now=now,
                )
            elif operation == "verify_revocation_ack":
                verify_revocation_ack_jws(
                    values["compact_jws"],
                    trusted_consumer_keys=values["trusted_consumer_keys"],
                    expected_tenant_id=values["expected_tenant_id"],
                    expected_consumer_id=values["expected_consumer_id"],
                    expected_event_digest=values["expected_event_digest"],
                    expected_consumer_epoch=values["expected_consumer_epoch"],
                    now=now,
                    max_age_seconds=300,
                    clock_skew_seconds=30,
                )
            elif operation == "assert_revocation_freshness":
                checked_at_value = values["checked_at"]
                if not isinstance(checked_at_value, str):
                    raise TypeError("checked_at must be an ISO-8601 timestamp")
                last_ack_value = values.get("last_ack_received_at")
                if last_ack_value is not None and not isinstance(last_ack_value, str):
                    raise TypeError("last_ack_received_at must be an ISO-8601 timestamp")
                status = RevocationFreshnessStatus(
                    tenant_id=values["tenant_id"],
                    consumer_id=values["consumer_id"],
                    current_epoch=values["current_epoch"],
                    acknowledged_epoch=values["acknowledged_epoch"],
                    latest_event_digest=values["latest_event_digest"],
                    checked_at=datetime.fromisoformat(checked_at_value),
                    history_integrity_ok=values["history_integrity_ok"],
                    pending_epoch=values["pending_epoch"],
                    last_ack_received_at=(
                        datetime.fromisoformat(last_ack_value)
                        if last_ack_value is not None
                        else None
                    ),
                )
                status.assert_fresh(
                    max_cache_age_seconds=5,
                    now=now,
                    clock_skew_seconds=30,
                )
            else:
                return {"decision": "error", "reason_code": "unsupported_operation"}
        except (
            RevocationDeliveryError,
            RevocationScopeError,
            TrustAnchorJwsError,
            TrustAnchorProofError,
            KeyError,
            OverflowError,
            TypeError,
            ValueError,
        ):
            return {"decision": "reject", "reason_code": "revocation_check_rejected"}
        return {"decision": "accept"}


class ReferenceConformanceTarget:
    """Dispatch isolated, side-effect-free probes to local reference verifiers."""

    def __init__(self) -> None:
        self._spiffe = ReferenceSpiffeTarget()
        self._delegation = ReferenceDelegationTarget()
        self._cross_layer = ReferenceCrossLayerTarget()
        self._revocation = ReferenceRevocationTarget()

    def evaluate(self, request: Mapping[str, Any]) -> Mapping[str, Any]:
        operation = request.get("operation")
        if operation == "verify_jwt_svid":
            return self._spiffe.evaluate(request)
        if operation == "verify_delegation_chain":
            return self._delegation.evaluate(request)
        if operation == "verify_cross_layer_binding":
            return self._cross_layer.evaluate(request)
        if operation in {"verify_revocation_request", "verify_revocation_epoch_chain", "verify_revocation_event", "verify_revocation_ack", "assert_revocation_freshness"}:
            return self._revocation.evaluate(request)
        return {"decision": "error", "reason_code": "unsupported_operation"}


def reference_target() -> ReferenceConformanceTarget:
    return ReferenceConformanceTarget()
