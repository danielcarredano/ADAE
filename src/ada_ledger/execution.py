from __future__ import annotations

import asyncio
import copy
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from ._mcp_identity import ADAE_SCOPE_EXECUTE, McpPrincipal
from .binding import VerifiedTransportIdentityBinding
from .canonical_json import sha256_json
from .interop import VerifiedSpiffeJwtSvid, VerifiedSpiffeJwtSvidProvider


class ExecutionDenied(RuntimeError):
    """Receipt verification, revocation, or execution policy denied an operation."""


class ExecutionAdapter(Protocol):
    action_name: str
    audiences: frozenset[str]

    async def execute(
        self,
        *,
        resource: str,
        parameters: Mapping[str, Any],
        amount_minor: int,
        currency: str | None,
        idempotency_key: str,
    ) -> Mapping[str, Any]:
        """Perform one idempotent downstream operation."""
        ...


@dataclass(frozen=True, slots=True)
class ExecutionOutcome:
    status: str
    action_jti: str
    action_digest: str
    attempt_id: str
    idempotency_key: str
    result: Mapping[str, Any]
    result_digest: str
    event_digest: str


class CryptoPolicyExecutionGate(Protocol):
    """Trusted in-process adapter that verifies policy and runtime crypto evidence.

    Implementations must load policy/key/epoch state from an independently
    authenticated source, verify the signed policy, and authenticate fresh
    runtime observations before returning an authorization record. They must
    never accept agent-supplied policy state or measurements as authoritative.
    """

    async def authorize_execution(
        self,
        *,
        tenant_id: str,
        principal_subject: str,
        oauth_client_id: str,
        action_jti: str,
        action_digest: str,
        executor_spiffe_id: str,
        target_workload_spiffe_id: str,
        action: Mapping[str, Any],
        parameters: Mapping[str, Any],
        now: datetime,
    ) -> Mapping[str, Any]:
        """Return an action-bound authorization record or raise to deny."""
        ...


class _CryptoPolicyGrantInvalid(ValueError):
    pass


class _CryptoPolicyGateDenied(RuntimeError):
    pass


_CRYPTO_POLICY_GRANT_PROFILE = "adae-crypto-execution-authorization/1"
_CRYPTO_POLICY_GRANT_FIELDS = frozenset(
    {
        "profile",
        "decision",
        "policy_id",
        "policy_epoch",
        "policy_digest",
        "tenant_id",
        "principal_subject",
        "oauth_client_id",
        "action_jti",
        "action_digest",
        "executor_spiffe_id",
        "target_workload_spiffe_id",
        "action_name",
        "audience",
        "resource_digest",
        "parameters_digest",
        "runtime_evidence_digest",
        "observed_at",
        "expires_at",
        "authorization_digest",
    }
)
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class PaymentReferenceExecutor:
    """A local payment simulator. It never connects to a payment processor."""

    action_name = "payment.create"
    audiences = frozenset({"adae://payments/reference"})

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._operations: dict[str, dict[str, Any]] = {}

    async def execute(
        self,
        *,
        resource: str,
        parameters: Mapping[str, Any],
        amount_minor: int,
        currency: str | None,
        idempotency_key: str,
    ) -> Mapping[str, Any]:
        with self._lock:
            prior = self._operations.get(idempotency_key)
            if prior is not None:
                return copy.deepcopy(prior)
            beneficiary = parameters.get("beneficiary")
            if not isinstance(beneficiary, str) or not beneficiary or len(beneficiary) > 128:
                raise ValueError("payment simulator requires a bounded beneficiary label")
            if isinstance(amount_minor, bool) or not isinstance(amount_minor, int) or amount_minor <= 0:
                raise ValueError("payment simulator requires a positive integer amount_minor")
            if not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency):
                raise ValueError("payment simulator requires an ISO-style currency code")
            result = {
                "simulated": True,
                "processor": "ADAE in-memory payment simulator",
                "payment_id": f"sim_pay_{sha256_json({'key': idempotency_key})[:20]}",
                "resource": resource,
                "beneficiary": beneficiary,
                "amount_minor": amount_minor,
                "currency": currency,
                "status": "succeeded",
                "idempotency_key": idempotency_key,
            }
            self._operations[idempotency_key] = result
            return copy.deepcopy(result)

    @property
    def operation_count(self) -> int:
        return len(self._operations)


class CloudOperationReferenceExecutor:
    """An in-memory cloud-resource simulator. It never calls AWS or another cloud."""

    action_name = "cloud.resource.apply"
    audiences = frozenset({"adae://cloud/reference"})

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._operations: dict[str, dict[str, Any]] = {}
        self._resources: dict[str, dict[str, Any]] = {}

    async def execute(
        self,
        *,
        resource: str,
        parameters: Mapping[str, Any],
        amount_minor: int,
        currency: str | None,
        idempotency_key: str,
    ) -> Mapping[str, Any]:
        del amount_minor, currency
        with self._lock:
            prior = self._operations.get(idempotency_key)
            if prior is not None:
                return copy.deepcopy(prior)
            if not isinstance(resource, str) or not resource.startswith("sim://"):
                raise ValueError("cloud simulator accepts sim:// resources only")
            operation = parameters.get("operation")
            if operation not in {"create", "update", "delete"}:
                raise ValueError("cloud simulator operation must be create, update, or delete")
            desired_state = parameters.get("desired_state", {})
            if not isinstance(desired_state, Mapping):
                raise TypeError("cloud simulator desired_state must be a JSON object")
            if operation == "delete":
                self._resources.pop(resource, None)
                current_state = None
            else:
                current_state = copy.deepcopy(dict(desired_state))
                self._resources[resource] = current_state
            result = {
                "simulated": True,
                "provider": "ADAE in-memory cloud simulator",
                "operation": operation,
                "resource": resource,
                "resource_state": current_state,
                "status": "succeeded",
                "idempotency_key": idempotency_key,
            }
            self._operations[idempotency_key] = result
            return copy.deepcopy(result)

    @property
    def operation_count(self) -> int:
        return len(self._operations)


class ExecutionGateway:
    """Actual tool-execution boundary: re-read receipt, claim once, then execute.

    The database claim is durable and revocation-linearized. An external process
    crash after claiming is intentionally not retried automatically. Exactly-once
    delivery to arbitrary remote systems is not generally achievable; adapters must
    honor the same stable idempotency key and operators reconcile an indeterminate
    attempt before any manual replay.
    """

    def __init__(
        self,
        *,
        ledger: Any,
        executor_svid: VerifiedSpiffeJwtSvid,
        executor_svid_audience: str,
        adapters: list[ExecutionAdapter],
        executor_svid_provider: VerifiedSpiffeJwtSvidProvider | None = None,
        attestation=None,
        clock: Any | None = None,
        require_cross_layer_binding: bool = False,
        replay_guard: Any | None = None,
        crypto_policy_gate: CryptoPolicyExecutionGate | None = None,
        require_crypto_policy: bool = False,
        crypto_policy_max_evidence_age_seconds: int = 30,
    ) -> None:
        if not isinstance(executor_svid, VerifiedSpiffeJwtSvid):
            raise TypeError("executor_svid must be obtained from the host SPIFFE JWT-SVID verifier")
        if executor_svid.audience != (executor_svid_audience,):
            raise ValueError("execution SVID must have exactly the configured gateway audience")
        if executor_svid.expires_at.tzinfo is None:
            raise ValueError("execution SVID expiry must be timezone-aware")
        required = ("claim_action_execution", "complete_action_execution")
        if any(not callable(getattr(ledger, item, None)) for item in required):
            raise TypeError("ledger does not implement the execution claim contract")
        if not adapters or len({item.action_name for item in adapters}) != len(adapters):
            raise ValueError("execution adapters must be non-empty with unique action names")
        self.attestation = attestation
        self.ledger = ledger
        self.executor_svid = executor_svid
        self.executor_svid_provider = executor_svid_provider
        self.executor_svid_audience = executor_svid_audience
        self.adapters = {item.action_name: item for item in adapters}
        self.clock = clock or (lambda: datetime.now(UTC))
        if not isinstance(require_cross_layer_binding, bool):
            raise TypeError("require_cross_layer_binding must be boolean")
        self.require_cross_layer_binding = require_cross_layer_binding
        if replay_guard is not None and not callable(getattr(replay_guard, "claim_execution", None)):
            raise TypeError("replay_guard must implement claim_execution")
        self.replay_guard = replay_guard
        if not isinstance(require_crypto_policy, bool):
            raise TypeError("require_crypto_policy must be boolean")
        if crypto_policy_gate is not None and not callable(
            getattr(crypto_policy_gate, "authorize_execution", None)
        ):
            raise TypeError("crypto_policy_gate must implement authorize_execution")
        if require_crypto_policy and crypto_policy_gate is None:
            raise ValueError("require_crypto_policy requires a trusted crypto_policy_gate")
        if crypto_policy_gate is not None and attestation is None:
            raise ValueError("crypto_policy_gate requires host attestation for the target workload SPIFFE ID")
        if (
            isinstance(crypto_policy_max_evidence_age_seconds, bool)
            or not isinstance(crypto_policy_max_evidence_age_seconds, int)
            or not 1 <= crypto_policy_max_evidence_age_seconds <= 300
        ):
            raise ValueError("crypto_policy_max_evidence_age_seconds must be between 1 and 300")
        self.crypto_policy_gate = crypto_policy_gate
        self.require_crypto_policy = require_crypto_policy
        self.crypto_policy_max_evidence_age_seconds = crypto_policy_max_evidence_age_seconds

    @property
    def executor_id(self) -> str:
        return self.executor_svid.spiffe_id.value

    async def _refresh_workload_identity(self) -> None:
        if self.executor_svid_provider is not None:
            fresh = await self.executor_svid_provider.get_verified_svid()
            if not isinstance(fresh, VerifiedSpiffeJwtSvid):
                raise ExecutionDenied("execution_workload_identity_unverified")
            if fresh.audience != (self.executor_svid_audience,):
                raise ExecutionDenied("execution_workload_audience_mismatch")
            if fresh.spiffe_id != self.executor_svid.spiffe_id:
                raise ExecutionDenied("execution_workload_identity_changed")
            self.executor_svid = fresh
        self._assert_workload_identity()

    def _assert_workload_identity(self) -> None:
        now = self.clock()
        if now.tzinfo is None or self.executor_svid.expires_at <= now.astimezone(UTC):
            raise ExecutionDenied("execution_workload_identity_expired")
        if self.executor_svid.audience != (self.executor_svid_audience,):
            raise ExecutionDenied("execution_workload_audience_mismatch")

    def _verify_receipt_context(
        self,
        *,
        context: Mapping[str, Any],
        principal: McpPrincipal,
        action_jti: str,
        action_digest: str,
        cross_layer_identity: VerifiedTransportIdentityBinding | None = None,
    ) -> tuple[ExecutionAdapter, dict[str, Any], dict[str, Any]]:
        action_record = context.get("action_record_json")
        parameters = context.get("parameters_json")
        delegation_digests = context.get("delegation_digests")
        verification = context.get("verification_json")
        if not all(isinstance(value, Mapping) for value in (action_record, parameters, verification)):
            raise ExecutionDenied("receipt_context_schema_invalid")
        action = dict(action_record)
        stored_digest = action.pop("action_digest", None)
        if stored_digest != action_digest or sha256_json(action) != action_digest:
            raise ExecutionDenied("action_receipt_digest_mismatch")
        if (
            context.get("tenant_id") != principal.tenant_id
            or context.get("action_jti") != action_jti
            or context.get("action_digest") != action_digest
            or action.get("jti") != action_jti
            or action.get("agent_id") != principal.subject
            or action.get("principal_subject") != principal.subject
            or action.get("oauth_client_id") != principal.client_id
        ):
            raise ExecutionDenied("receipt_identity_binding_mismatch")
        parameter_record = dict(parameters)
        if (
            action.get("parameters") != parameter_record
            or action.get("parameters_digest") != sha256_json(parameter_record)
            or context.get("parameters_digest") != sha256_json(parameter_record)
        ):
            raise ExecutionDenied("receipt_parameters_digest_mismatch")
        if (
            not isinstance(delegation_digests, list)
            or not delegation_digests
            or any(not isinstance(item, str) or not re.fullmatch(r"[a-f0-9]{64}", item) for item in delegation_digests)
            or len(delegation_digests) != len(set(delegation_digests))
            or action.get("delegation_digest") != delegation_digests[-1]
        ):
            raise ExecutionDenied("receipt_delegation_chain_incomplete")
        verification_record = dict(verification)
        result_json = verification_record.get("result_json")
        if self.require_cross_layer_binding:
            if not isinstance(cross_layer_identity, VerifiedTransportIdentityBinding):
                raise ExecutionDenied("cross_layer_transport_identity_required")
            stored_identity = result_json.get("cross_layer_identity") if isinstance(result_json, Mapping) else None
            stored_binding = result_json.get("cross_layer_binding") if isinstance(result_json, Mapping) else None
            if not isinstance(stored_identity, Mapping) or not isinstance(stored_binding, Mapping):
                raise ExecutionDenied("cross_layer_receipt_evidence_missing")
            if (
                stored_identity.get("transport_peer_spiffe_id") != cross_layer_identity.transport_peer_spiffe_id
                or stored_identity.get("application_principal") != principal.subject
                or stored_binding.get("transport_peer_spiffe_id") != cross_layer_identity.transport_peer_spiffe_id
                or stored_binding.get("application_principal") != principal.subject
                or stored_binding.get("delegation_chain_digest") != action.get("delegation_digest")
                or stored_binding.get("relay_policy_id") != cross_layer_identity.relay_policy_id
                or stored_binding.get("relay_policy_version") != cross_layer_identity.relay_policy_version
            ):
                raise ExecutionDenied("cross_layer_receipt_identity_binding_mismatch")
        if (
            context.get("verification_digest") != sha256_json(verification_record)
            or context.get("evidence_digest") != verification_record.get("result_digest")
            or not isinstance(result_json, Mapping)
            or verification_record.get("result_digest") != sha256_json(dict(result_json))
            or dict(result_json).get("parameters_digest") != context.get("parameters_digest")
            or dict(result_json).get("parameters") != parameter_record
            or dict(result_json).get("executor_spiffe_id") != self.executor_id
        ):
            raise ExecutionDenied("receipt_verification_evidence_mismatch")
        adapter = self.adapters.get(str(action.get("action")))
        if adapter is None or action.get("audience") not in adapter.audiences:
            raise ExecutionDenied("no_executor_registered_for_receipt_action_and_audience")
        if not all(isinstance(action.get(field), str) and action.get(field) for field in ("resource", "audience")):
            raise ExecutionDenied("receipt_resource_binding_invalid")
        amount = action.get("amount_minor", 0)
        currency = action.get("currency")
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise ExecutionDenied("receipt_amount_invalid")
        if currency is not None and (not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency)):
            raise ExecutionDenied("receipt_currency_invalid")
        return adapter, dict(action), parameter_record

    async def _complete_cancelled_pre_dispatch(
        self,
        *,
        tenant_id: str,
        action_jti: str,
        reason_code: str,
    ) -> None:
        """Best-effort durable completion when cancellation precedes adapter dispatch."""
        result = {"status": "failed", "reason_code": reason_code}
        completion = asyncio.create_task(
            self.ledger.complete_action_execution(
                tenant_id=tenant_id,
                action_jti=action_jti,
                status="failed",
                result=result,
                failure_code=reason_code,
            )
        )
        try:
            await asyncio.shield(completion)
        except asyncio.CancelledError:
            # A second cancellation must not abandon the already-created ledger write.
            await completion

    async def _revalidate_dispatch_authority(
        self,
        *,
        principal: McpPrincipal,
        action: Mapping[str, Any],
        target_workload_spiffe_id: str | None,
        cross_layer_identity: VerifiedTransportIdentityBinding | None,
    ) -> None:
        """Recheck all time-bounded authority after an asynchronous policy gate."""
        await self._refresh_workload_identity()
        fresh_peer_expiry: datetime | None = None
        if self.attestation is not None:
            peer = await self.attestation.peer(principal)
            peer.check(principal.subject, self.clock())
            if peer.spiffe_id != target_workload_spiffe_id:
                raise ExecutionDenied("execution_peer_identity_changed")
            if not peer.svid.issuer_digest or not self.executor_svid.issuer_digest:
                raise ExecutionDenied("execution_peer_or_executor_issuer_unverified")
            fresh_peer_expiry = peer.svid.expires_at

        # No awaits follow this snapshot: it is the last local check before dispatch.
        now = self.clock()
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ExecutionDenied("execution_clock_invalid")
        now = now.astimezone(UTC)
        if self.executor_svid.expires_at.tzinfo is None or self.executor_svid.expires_at <= now:
            raise ExecutionDenied("execution_workload_identity_expired")
        if self.executor_svid.audience != (self.executor_svid_audience,):
            raise ExecutionDenied("execution_workload_audience_mismatch")

        action_expiry = action.get("expires_at")
        if "expires_at" in action and (type(action_expiry) is not int or now.timestamp() >= action_expiry):
            raise ExecutionDenied("execution_authority_expired")
        if self.attestation is not None and (
            fresh_peer_expiry is None
            or fresh_peer_expiry.tzinfo is None
            or fresh_peer_expiry <= now
        ):
            raise ExecutionDenied("execution_peer_identity_expired")
        if cross_layer_identity is not None and (
            cross_layer_identity.svid_expires_at.tzinfo is None
            or cross_layer_identity.svid_expires_at <= now
        ):
            raise ExecutionDenied("execution_cross_layer_identity_expired")

    def _verify_crypto_policy_grant(
        self,
        grant: Mapping[str, Any],
        *,
        principal: McpPrincipal,
        action_jti: str,
        action_digest: str,
        target_workload_spiffe_id: str,
        action: Mapping[str, Any],
        parameters: Mapping[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(grant, Mapping):
            raise _CryptoPolicyGrantInvalid("crypto policy gate did not return an authorization object")
        material = dict(grant)
        if set(material) != _CRYPTO_POLICY_GRANT_FIELDS:
            raise _CryptoPolicyGrantInvalid("crypto policy authorization fields are incomplete or unsupported")
        if material.get("decision") != "allow":
            raise _CryptoPolicyGateDenied("crypto policy gate denied the protected action")
        if material.get("profile") != _CRYPTO_POLICY_GRANT_PROFILE:
            raise _CryptoPolicyGrantInvalid("crypto policy authorization profile is unsupported")
        for field_name, expected in (
            ("tenant_id", principal.tenant_id),
            ("principal_subject", principal.subject),
            ("oauth_client_id", principal.client_id),
            ("action_jti", action_jti),
            ("action_digest", action_digest),
            ("executor_spiffe_id", self.executor_id),
            ("target_workload_spiffe_id", target_workload_spiffe_id),
            ("action_name", action.get("action")),
            ("audience", action.get("audience")),
            ("resource_digest", sha256_json({"resource": action.get("resource")})),
            ("parameters_digest", sha256_json(dict(parameters))),
        ):
            if material.get(field_name) != expected:
                raise _CryptoPolicyGrantInvalid(f"crypto policy authorization {field_name} binding mismatch")
        if not isinstance(material.get("policy_id"), str) or not material["policy_id"] or len(material["policy_id"]) > 256:
            raise _CryptoPolicyGrantInvalid("crypto policy authorization policy_id is invalid")
        epoch = material.get("policy_epoch")
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            raise _CryptoPolicyGrantInvalid("crypto policy authorization policy_epoch is invalid")
        for field_name in ("policy_digest", "runtime_evidence_digest", "authorization_digest"):
            value = material.get(field_name)
            if not isinstance(value, str) or not _SHA256_DIGEST_RE.fullmatch(value):
                raise _CryptoPolicyGrantInvalid(f"crypto policy authorization {field_name} is invalid")
        observed_at = material.get("observed_at")
        expires_at = material.get("expires_at")
        if any(isinstance(value, bool) or not isinstance(value, int) for value in (observed_at, expires_at)):
            raise _CryptoPolicyGrantInvalid("crypto policy authorization timestamps must be integer Unix seconds")
        now = self.clock()
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise _CryptoPolicyGrantInvalid("execution clock must return a timezone-aware timestamp")
        now_seconds = int(now.astimezone(UTC).timestamp())
        if observed_at > now_seconds + 5:
            raise _CryptoPolicyGrantInvalid("crypto policy runtime evidence is from the future")
        if now_seconds - observed_at > self.crypto_policy_max_evidence_age_seconds:
            raise _CryptoPolicyGrantInvalid("crypto policy runtime evidence is stale")
        if expires_at <= now_seconds or expires_at <= observed_at:
            raise _CryptoPolicyGrantInvalid("crypto policy authorization has expired")
        if expires_at - observed_at > self.crypto_policy_max_evidence_age_seconds:
            raise _CryptoPolicyGrantInvalid("crypto policy authorization lifetime exceeds its freshness bound")
        digest_material = dict(material)
        digest_material.pop("authorization_digest")
        if material["authorization_digest"] != "sha256:" + sha256_json(digest_material):
            raise _CryptoPolicyGrantInvalid("crypto policy authorization digest mismatch")
        return copy.deepcopy(material)

    async def execute(
        self,
        *,
        principal: McpPrincipal,
        action_jti: str,
        action_digest: str,
        cross_layer_identity: VerifiedTransportIdentityBinding | None = None,
    ) -> ExecutionOutcome:
        if self.require_crypto_policy and self.crypto_policy_gate is None:
            raise ExecutionDenied("crypto_policy_gate_required")
        if ADAE_SCOPE_EXECUTE not in principal.scopes:
            raise ExecutionDenied("missing_execute_scope")
        if not isinstance(action_jti, str) or not action_jti or not re.fullmatch(r"[a-f0-9]{64}", action_digest):
            raise ExecutionDenied("invalid_receipt_reference")
        await self._refresh_workload_identity()
        peer_args = {}
        target_workload_spiffe_id = None
        if self.attestation is not None:
            peer = await self.attestation.peer(principal)
            peer.check(principal.subject, self.clock())
            target_workload_spiffe_id = peer.spiffe_id
            if not peer.svid.issuer_digest or not self.executor_svid.issuer_digest:
                raise ExecutionDenied("verified peer and executor issuer digests required")
            peer_args = {"request_peer": peer.spiffe_id, "peer_dependencies": [*peer.dependency_digests, peer.svid.issuer_digest, self.executor_svid.issuer_digest],
                         "peer_expires_at": int(peer.svid.expires_at.timestamp())}
        if self.crypto_policy_gate is not None and not target_workload_spiffe_id:
            raise ExecutionDenied("crypto_policy_target_workload_identity_required")
        if self.crypto_policy_gate is not None and cross_layer_identity is not None:
            if not isinstance(cross_layer_identity, VerifiedTransportIdentityBinding):
                raise ExecutionDenied("crypto_policy_cross_layer_identity_unverified")
            if (
                cross_layer_identity.application_principal != principal.subject
                or cross_layer_identity.transport_peer_spiffe_id != target_workload_spiffe_id
                or cross_layer_identity.svid_expires_at.tzinfo is None
                or cross_layer_identity.svid_expires_at <= self.clock()
                or not cross_layer_identity.transport_connection_id
            ):
                raise ExecutionDenied("crypto_policy_cross_layer_identity_mismatch")
        claim = await self.ledger.claim_action_execution(
            **peer_args,
            tenant_id=principal.tenant_id,
            action_jti=action_jti,
            action_digest=action_digest,
            principal_subject=principal.subject,
            oauth_client_id=principal.client_id,
            executor_id=self.executor_id,
            allowed_audiences=sorted({aud for item in self.adapters.values() for aud in item.audiences}),
        )
        attempt_id = str(claim["attempt_id"])
        idempotency_key = str(claim["idempotency_key"])
        context = claim.get("receipt_context")
        if not isinstance(context, Mapping):
            result = {"status": "failed", "reason_code": "receipt_context_missing"}
            completed = await self.ledger.complete_action_execution(
                tenant_id=principal.tenant_id, action_jti=action_jti,
                status="failed", result=result, failure_code="receipt_context_missing",
            )
            return ExecutionOutcome(
                status="failed", action_jti=action_jti, action_digest=action_digest,
                attempt_id=attempt_id, idempotency_key=idempotency_key,
                result=result, result_digest=sha256_json(result),
                event_digest=str(completed["event_digest"]),
            )
        try:
            adapter, action, parameters = self._verify_receipt_context(
                context=context, principal=principal,
                action_jti=action_jti, action_digest=action_digest,
                cross_layer_identity=cross_layer_identity,
            )
        except (ExecutionDenied, TypeError, ValueError, KeyError, AttributeError):
            result = {"status": "failed", "reason_code": "receipt_verification_failed"}
            completed = await self.ledger.complete_action_execution(
                tenant_id=principal.tenant_id, action_jti=action_jti,
                status="failed", result=result, failure_code="receipt_verification_failed",
            )
            return ExecutionOutcome(
                status="failed", action_jti=action_jti, action_digest=action_digest,
                attempt_id=attempt_id, idempotency_key=idempotency_key,
                result=result, result_digest=sha256_json(result),
                event_digest=str(completed["event_digest"]),
            )
        if self.replay_guard is not None:
            try:
                await self.replay_guard.claim_execution(
                    tenant_id=principal.tenant_id,
                    action_jti=action_jti,
                    action_digest=action_digest,
                    delegation_digest=str(action["delegation_digest"]),
                    delegation_digests=list(context["delegation_digests"]),
                    attempt_id=attempt_id,
                    principal_subject=principal.subject,
                    oauth_client_id=principal.client_id,
                    executor_id=self.executor_id,
                )
            except Exception:  # noqa: BLE001 - replay coordinator failure must fail closed before effects
                result = {"status": "failed", "reason_code": "distributed_replay_claim_rejected"}
                completed = await self.ledger.complete_action_execution(
                    tenant_id=principal.tenant_id,
                    action_jti=action_jti,
                    status="failed",
                    result=result,
                    failure_code="distributed_replay_claim_rejected",
                )
                return ExecutionOutcome(
                    status="failed",
                    action_jti=action_jti,
                    action_digest=action_digest,
                    attempt_id=attempt_id,
                    idempotency_key=idempotency_key,
                    result=result,
                    result_digest=str(completed.get("result_digest") or sha256_json(result)),
                    event_digest=str(completed["event_digest"]),
                )
        try:
            # Revalidate identity after the durable claim but before entering the
            # adapter call. Failure here is known to precede the external effect,
            # so it must not be mislabeled as an indeterminate provider outcome.
            await self._refresh_workload_identity()
            if self.attestation is not None or "expires_at" in action:
                deadlines = [action.get("expires_at")]
                if self.attestation is not None:
                    deadlines.append(peer_args.get("peer_expires_at"))
                if any(type(d) is not int or self.clock().timestamp() >= d for d in deadlines):
                    raise ExecutionDenied("execution_authority_expired")
        except asyncio.CancelledError:
            await self._complete_cancelled_pre_dispatch(
                tenant_id=principal.tenant_id,
                action_jti=action_jti,
                reason_code="execution_cancelled_before_dispatch",
            )
            raise
        except Exception:  # noqa: BLE001 - no adapter call has started at this point
            result = {"status": "failed", "reason_code": "executor_identity_revalidation_failed"}
            completed = await self.ledger.complete_action_execution(
                tenant_id=principal.tenant_id,
                action_jti=action_jti,
                status="failed",
                result=result,
                failure_code="executor_identity_revalidation_failed",
            )
            return ExecutionOutcome(
                status="failed",
                action_jti=action_jti,
                action_digest=action_digest,
                attempt_id=attempt_id,
                idempotency_key=idempotency_key,
                result=result,
                result_digest=str(completed["result_digest"]),
                event_digest=str(completed["event_digest"]),
            )
        crypto_policy_authorization = None
        if self.crypto_policy_gate is not None:
            try:
                gate_result = await self.crypto_policy_gate.authorize_execution(
                    tenant_id=principal.tenant_id,
                    principal_subject=principal.subject,
                    oauth_client_id=principal.client_id,
                    action_jti=action_jti,
                    action_digest=action_digest,
                    executor_spiffe_id=self.executor_id,
                    target_workload_spiffe_id=target_workload_spiffe_id,
                    action=copy.deepcopy(action),
                    parameters=copy.deepcopy(parameters),
                    now=self.clock(),
                )
                # Snapshot untrusted gate output once. Re-verify this immutable
                # snapshot after every awaited identity check, immediately before
                # adapter dispatch, so expiry/evidence-age cannot cross that wait.
                grant_snapshot = copy.deepcopy(gate_result)
                crypto_policy_authorization = self._verify_crypto_policy_grant(
                    grant_snapshot,
                    principal=principal,
                    action_jti=action_jti,
                    action_digest=action_digest,
                    target_workload_spiffe_id=target_workload_spiffe_id,
                    action=action,
                    parameters=parameters,
                )
                await self._revalidate_dispatch_authority(
                    principal=principal,
                    action=action,
                    target_workload_spiffe_id=target_workload_spiffe_id,
                    cross_layer_identity=cross_layer_identity,
                )
                # There are no further awaits between this final freshness check
                # and adapter.execute(). A grant that expired during revalidation
                # or whose runtime evidence aged out fails closed here.
                crypto_policy_authorization = self._verify_crypto_policy_grant(
                    grant_snapshot,
                    principal=principal,
                    action_jti=action_jti,
                    action_digest=action_digest,
                    target_workload_spiffe_id=target_workload_spiffe_id,
                    action=action,
                    parameters=parameters,
                )
            except asyncio.CancelledError:
                await self._complete_cancelled_pre_dispatch(
                    tenant_id=principal.tenant_id,
                    action_jti=action_jti,
                    reason_code="crypto_policy_gate_cancelled",
                )
                raise
            except ExecutionDenied:
                reason_code = "execution_authority_revalidation_failed"
            except _CryptoPolicyGateDenied:
                reason_code = "crypto_policy_denied"
            except _CryptoPolicyGrantInvalid:
                reason_code = "crypto_policy_authorization_invalid"
            except Exception:  # noqa: BLE001 - gate failure must not reach an adapter
                reason_code = "crypto_policy_gate_unavailable"
            else:
                reason_code = None
            if reason_code is not None:
                result = {"status": "failed", "reason_code": reason_code}
                completed = await self.ledger.complete_action_execution(
                    tenant_id=principal.tenant_id,
                    action_jti=action_jti,
                    status="failed",
                    result=result,
                    failure_code=reason_code,
                )
                return ExecutionOutcome(
                    status="failed",
                    action_jti=action_jti,
                    action_digest=action_digest,
                    attempt_id=attempt_id,
                    idempotency_key=idempotency_key,
                    result=result,
                    result_digest=str(completed["result_digest"]),
                    event_digest=str(completed["event_digest"]),
                )
        try:
            downstream_result = await adapter.execute(
                resource=str(action["resource"]),
                parameters=parameters,
                amount_minor=int(action.get("amount_minor", 0)),
                currency=action.get("currency"),
                idempotency_key=idempotency_key,
            )
            if not isinstance(downstream_result, Mapping):
                raise TypeError("executor result must be an object")
            result = dict(downstream_result)
            if crypto_policy_authorization is not None:
                result["crypto_policy_authorization"] = crypto_policy_authorization
            status = "succeeded"
            failure_code = None
        except Exception:  # noqa: BLE001 - effect may have happened before transport failure
            result = {"status": "indeterminate", "reason_code": "executor_outcome_unknown"}
            if crypto_policy_authorization is not None:
                result["crypto_policy_authorization"] = crypto_policy_authorization
            status = "indeterminate"
            failure_code = "executor_outcome_unknown"
        completed = await self.ledger.complete_action_execution(
            tenant_id=principal.tenant_id,
            action_jti=action_jti,
            status=status,
            result=result,
            failure_code=failure_code,
        )
        return ExecutionOutcome(
            status=status,
            action_jti=action_jti,
            action_digest=action_digest,
            attempt_id=attempt_id,
            idempotency_key=idempotency_key,
            result=result,
            result_digest=str(completed["result_digest"]),
            event_digest=str(completed["event_digest"]),
        )
