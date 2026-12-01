from __future__ import annotations

"""ADAE's optional local reference adapter for the open conformance runner."""

from collections.abc import Mapping
from typing import Any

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


def reference_target() -> ReferenceSpiffeTarget:
    return ReferenceSpiffeTarget()
