"""AuthZEN evaluation for PEPs that enforce ADAE's execution gateway."""

from __future__ import annotations

import logging
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from ._mcp_identity import ADAE_SCOPE_EXECUTE, McpPrincipal
from .authzen import MAX_EVALUATION_BYTES, AuthzenRequestError, parse_access_evaluation
from .binding import VerifiedTransportIdentityBinding
from .execution import ExecutionDenied, ExecutionGateway
from .postgres import LedgerRejected, ReplayDetected

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AuthzenCaller:
    """Identity authenticated by the deployment's trusted PEP authenticator."""

    principal: McpPrincipal
    transport_identity: VerifiedTransportIdentityBinding | None = None


AuthzenAuthenticator = Callable[[Request], Awaitable[AuthzenCaller | None]]


def create_authzen_app(
    *, gateway: ExecutionGateway, authenticate: AuthzenAuthenticator, auth_challenge: str | None = None,
) -> Starlette:
    """Create a receipt-bound PDP for an ADAE execution-gateway PEP.

    The authenticator must verify the PEP and return its authenticated ADAE
    principal. The PEP MUST execute exclusively via this gateway, which claims
    the receipt once and rechecks revocation immediately before side effects.
    A positive response is a snapshot, not a claim or a receipt.
    """
    if not isinstance(gateway, ExecutionGateway):
        raise TypeError("gateway must be an ADAE ExecutionGateway")
    if not callable(authenticate) or not callable(getattr(gateway.ledger, "preview_action_execution", None)):
        raise TypeError("trusted authentication and receipt preview are required")
    if auth_challenge is not None and (
        not isinstance(auth_challenge, str) or not auth_challenge.isascii()
        or not auth_challenge or any(ord(ch) < 32 or ord(ch) == 127 for ch in auth_challenge)
    ):
        raise ValueError("authentication challenge must be printable ASCII")

    async def evaluate(request: Request) -> Response:
        request_id = request.headers.get("x-request-id")
        headers = {"X-Request-ID": request_id} if request_id is not None else {}

        def response(content: dict[str, Any], status: int = 200) -> JSONResponse:
            return JSONResponse(content, status_code=status, headers=headers)

        try:
            caller = await authenticate(request)
        except Exception:
            logger.exception("AuthZEN authenticator failed")
            return response({"error": "authentication_unavailable"}, 503)
        if not isinstance(caller, AuthzenCaller) or not isinstance(caller.principal, McpPrincipal):
            if auth_challenge is not None:
                headers["WWW-Authenticate"] = auth_challenge
            return response({"error": "unauthorized"}, 401)

        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            return response({"error": "unsupported_media_type"}, 415)
        body = bytearray()
        async for part in request.stream():
            body.extend(part)
            if len(body) > MAX_EVALUATION_BYTES:
                return response({"error": "request_too_large"}, 413)
        try:
            evaluation = parse_access_evaluation(bytes(body))
        except AuthzenRequestError:
            return response({"error": "invalid_request"}, 400)

        principal = caller.principal
        ref = evaluation.context.get("adae")
        if (
            ADAE_SCOPE_EXECUTE not in principal.scopes
            or evaluation.subject.type != "adae-principal"
            or evaluation.subject.id != principal.subject
            or evaluation.resource.type != "adae-resource"
            or evaluation.subject.properties
            or evaluation.resource.properties
            or not isinstance(ref, Mapping)
            or set(ref) != {"action_jti", "action_digest"}
            or not isinstance(ref.get("action_jti"), str)
            or not ref["action_jti"]
            or not isinstance(ref.get("action_digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", ref["action_digest"])
        ):
            return response({"decision": False})
        try:
            await gateway._refresh_workload_identity()
            peer_args: dict[str, Any] = {}
            if gateway.attestation is not None:
                peer = await gateway.attestation.peer(principal)
                peer.check(principal.subject, gateway.clock())
                if not peer.svid.issuer_digest or not gateway.executor_svid.issuer_digest:
                    raise ExecutionDenied("verified peer and executor issuer digests required")
                peer_args = {
                    "request_peer": peer.spiffe_id,
                    "peer_dependencies": [*peer.dependency_digests, peer.svid.issuer_digest,
                                          gateway.executor_svid.issuer_digest],
                    "peer_expires_at": int(peer.svid.expires_at.timestamp()),
                }
            receipt = await gateway.ledger.preview_action_execution(
                tenant_id=principal.tenant_id, action_jti=ref["action_jti"], action_digest=ref["action_digest"],
                principal_subject=principal.subject, oauth_client_id=principal.client_id,
                executor_id=gateway.executor_id,
                allowed_audiences=sorted({aud for adapter in gateway.adapters.values() for aud in adapter.audiences}),
                **peer_args,
            )
            _adapter, action, parameters = gateway._verify_receipt_context(
                context=receipt, principal=principal, action_jti=ref["action_jti"], action_digest=ref["action_digest"],
                cross_layer_identity=caller.transport_identity,
            )
            expected_properties = {
                "audience": action["audience"],
                "amount_minor": action.get("amount_minor", 0),
                "currency": action.get("currency"),
                "parameters": parameters,
            }
            # Compare JSON canonical encodings so bools never equal integer amounts.
            from .canonical_json import canonicalize_json

            allowed = (
                evaluation.action.name == action["action"]
                and evaluation.resource.id == action["resource"]
                and canonicalize_json(evaluation.action.properties) == canonicalize_json(expected_properties)
            )
            return response({"decision": allowed})
        except (ExecutionDenied, LedgerRejected, ReplayDetected, ValueError, TypeError, KeyError):
            return response({"decision": False})
        except Exception:
            logger.exception("AuthZEN receipt evaluation failed")
            return response({"error": "evaluation_unavailable"}, 503)

    async def method_not_allowed(request: Request) -> Response:
        headers = {"Allow": "POST"}
        if "x-request-id" in request.headers:
            headers["X-Request-ID"] = request.headers["x-request-id"]
        return JSONResponse({"error": "method_not_allowed"}, status_code=405, headers=headers)

    return Starlette(routes=[
        Route("/access/v1/evaluation", evaluate, methods=["POST"]),
        Route("/access/v1/evaluation", method_not_allowed, methods=["GET", "PUT", "PATCH", "DELETE", "OPTIONS"]),
    ])
