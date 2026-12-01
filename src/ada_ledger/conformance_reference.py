from __future__ import annotations

"""ADAE's optional local reference adapters for the open conformance runner."""

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from ada_ledger.delegation import DelegationChainError, verify_delegation_chain
from ada_ledger.interop import InteropCredentialError, verify_jwt_svid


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


class ReferenceDelegationTarget:
    """ADAE's in-process signed delegation-chain verifier."""

    name = "ADAE local delegation-chain verifier"

    def evaluate(self, request: Mapping[str, Any]) -> Mapping[str, Any]:
        if request.get("operation") != "verify_delegation_chain":
            return {"decision": "error", "reason_code": "unsupported_operation"}
        values = request.get("input")
        if not isinstance(values, Mapping):
            return {"decision": "error", "reason_code": "invalid_probe"}
        try:
            now_value = values["now"]
            if not isinstance(now_value, str):
                raise TypeError("now must be an ISO-8601 timestamp")
            now = datetime.fromisoformat(now_value)
            verify_delegation_chain(
                values["chain"],
                trusted_root_keys=values["trusted_root_keys"],
                expected_root_issuer=values["expected_root_issuer"],
                expected_audience=values["expected_audience"],
                required_action=values["required_action"],
                required_resource=values["required_resource"],
                now=now,
                max_chain_length=values["max_chain_length"],
            )
        except (DelegationChainError, KeyError, OverflowError, TypeError, ValueError):
            return {"decision": "reject", "reason_code": "delegation_rejected"}
        return {"decision": "accept"}


class ReferenceConformanceTarget:
    """Dispatch isolated, side-effect-free probes to local reference verifiers."""

    def __init__(self) -> None:
        self._spiffe = ReferenceSpiffeTarget()
        self._delegation = ReferenceDelegationTarget()

    def evaluate(self, request: Mapping[str, Any]) -> Mapping[str, Any]:
        operation = request.get("operation")
        if operation == "verify_jwt_svid":
            return self._spiffe.evaluate(request)
        if operation == "verify_delegation_chain":
            return self._delegation.evaluate(request)
        return {"decision": "error", "reason_code": "unsupported_operation"}


def reference_target() -> ReferenceConformanceTarget:
    return ReferenceConformanceTarget()
