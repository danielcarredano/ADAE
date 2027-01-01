from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from .argument_constraints import (
    ARGUMENT_CONSTRAINTS_PROFILE,
    ArgumentConstraintError,
    verify_argument_constraints_chain,
)
from .attestation import HostAttestation, attest
from .binding import (
    CrossLayerBindingError,
    VerifiedCrossLayerBinding,
    VerifiedTransportIdentityBinding,
    verify_delegatee_proof,
)
from .canonical_json import canonicalize_json, sha256_json
from .delegation import DelegationChainError, delegation_digest, verify_delegation_chain
from .interop import VerifiedSpiffeJwtSvid, VerifiedSpiffeJwtSvidProvider
from .mcp_server import (
    McpActionRequest,
    McpAuthorizationDecision,
    McpPrincipal,
    McpRevocationRequest,
    McpRevocationStatus,
)
from .postgres import LedgerRejected, PostgresLedger, ReplayDetected
from .request_path import COUNT_HOLDER_DENIED, RequestDenied, RevocationEpochClaim
from .revocation_delivery import RevocationFreshnessError
from .revocation_subjects import chain_revocation_subjects, principal_subject_digest
from .trust import trust_anchor_subject_digest


def _chain_dependencies(chain, root_keys):
    root_key = root_keys[chain[0]["payload"]["issuer_key_id"]]
    keys = [root_key, *(e["payload"]["delegatee_signing_key"] for e in chain)]
    return {trust_anchor_subject_digest(key).removeprefix("sha256:") for key in keys}


class EnterpriseAuthorizationError(RuntimeError):
    """A host-controlled identity, policy, or trust configuration is invalid."""


class _PolicyDenied(Exception):
    """Internal expected denial used to avoid exposing policy details to the caller."""


class PostgresMcpAuthorizationBackend:
    """Concrete MCP authorization backend backed by tenant policy and the ADAE ledger.

    The bearer token identifies the delegated agent principal in its verified `sub`.
    Root-authority keys and principal capability policy are resolved from the tenant's
    database records. The executing ADAE service supplies a separately verified SPIFFE
    SVID; this is the revocation consumer identity enforced by the atomic PostgreSQL
    action function, not an identity claimed by the MCP caller.
    """

    supports_argument_constraints = True

    def __init__(
        self,
        *,
        ledger: PostgresLedger,
        executor_svid: VerifiedSpiffeJwtSvid,
        executor_svid_audience: str,
        executor_svid_provider: VerifiedSpiffeJwtSvidProvider | None = None,
        policy_version: str = "adae-enterprise-policy/1",
        max_revocation_cache_age_seconds: int = 5,
        attestation: HostAttestation | None = None,
        clock: Any | None = None,
        require_cross_layer_binding: bool = False,
        require_argument_constraints: bool = False,
        pop_audience: str = "adae-mcp",
    ) -> None:
        if not isinstance(ledger, PostgresLedger) and not all(
            hasattr(ledger, name)
            for name in (
                "get_principal_policy",
                "resolve_delegation_root_keys",
                "get_effective_revoked_subjects",
                "get_revocation_freshness",
                "get_active_revocation_consumer_keys",
                "consume_authorized_action",
            )
        ):
            raise TypeError("ledger does not implement the ADAE authorization ledger contract")
        if not isinstance(executor_svid, VerifiedSpiffeJwtSvid):
            raise TypeError("executor_svid must be a cryptographically verified SPIFFE JWT-SVID")
        if executor_svid.audience != (executor_svid_audience,):
            raise ValueError("executor SVID must have exactly the configured execution-service audience")
        if executor_svid.expires_at.tzinfo is None or executor_svid.expires_at <= datetime.now(UTC):
            raise ValueError("executor SVID must be unexpired and timezone-aware")
        if not isinstance(policy_version, str) or not policy_version:
            raise ValueError("policy_version is required")
        if (
            isinstance(max_revocation_cache_age_seconds, bool)
            or not isinstance(max_revocation_cache_age_seconds, int)
            or max_revocation_cache_age_seconds < 0
            or max_revocation_cache_age_seconds > 30
        ):
            raise ValueError("revocation freshness limit must be between 0 and 30 seconds")
        self.attestation = attestation
        self.ledger = ledger
        self.executor_svid = executor_svid
        self.executor_svid_provider = executor_svid_provider
        self.executor_svid_audience = executor_svid_audience
        self.policy_version = policy_version
        self.max_revocation_cache_age_seconds = max_revocation_cache_age_seconds
        self.clock = clock or (lambda: datetime.now(UTC))
        if not isinstance(require_cross_layer_binding, bool):
            raise TypeError("require_cross_layer_binding must be boolean")
        self.require_cross_layer_binding = require_cross_layer_binding
        if not isinstance(require_argument_constraints, bool):
            raise TypeError("require_argument_constraints must be boolean")
        self.require_argument_constraints = require_argument_constraints
        if not isinstance(pop_audience, str) or not pop_audience:
            raise ValueError("pop_audience is required")
        self.pop_audience = pop_audience

    @property
    def consumer_id(self) -> str:
        return self.executor_svid.spiffe_id.value

    async def _refresh_executor_identity(self) -> None:
        if self.executor_svid_provider is not None:
            fresh = await self.executor_svid_provider.get_verified_svid()
            if not isinstance(fresh, VerifiedSpiffeJwtSvid):
                raise EnterpriseAuthorizationError("workload identity provider returned an unverified SVID")
            if fresh.audience != (self.executor_svid_audience,):
                raise EnterpriseAuthorizationError("refreshed executor SVID audience is invalid")
            if self.executor_svid is not None and fresh.spiffe_id != self.executor_svid.spiffe_id:
                raise EnterpriseAuthorizationError("executor SPIFFE identity changed during rotation")
            self.executor_svid = fresh
        self._assert_executor_identity_current()

    def _assert_executor_identity_current(self) -> None:
        now = self.clock()
        if now.tzinfo is None:
            raise EnterpriseAuthorizationError("host clock must be timezone-aware")
        if self.executor_svid is None:
            raise EnterpriseAuthorizationError("executor workload identity is not initialized")
        if self.executor_svid.expires_at <= now.astimezone(UTC):
            raise EnterpriseAuthorizationError("ADAE execution workload SVID has expired")
        if self.executor_svid.audience != (self.executor_svid_audience,):
            raise EnterpriseAuthorizationError("ADAE execution workload SVID audience is invalid")

    def _assert_cross_layer_binding(self, request: McpActionRequest | McpRevocationRequest) -> None:
        identity = request.cross_layer_identity
        binding = request.cross_layer_binding
        if not self.require_cross_layer_binding:
            return
        if not isinstance(identity, VerifiedTransportIdentityBinding) or not isinstance(binding, VerifiedCrossLayerBinding):
            raise _PolicyDenied("cross_layer_identity_required")
        now = self.clock()
        if now.tzinfo is None or identity.svid_expires_at <= now.astimezone(UTC):
            raise _PolicyDenied("cross_layer_identity_expired")
        if isinstance(request, McpActionRequest):
            expected_action, expected_resource, expected_audience = request.action, request.resource, request.audience
        else:
            terminal = request.delegation_chain[-1].get("payload") if request.delegation_chain else None
            if not isinstance(terminal, Mapping):
                raise _PolicyDenied("cross_layer_delegation_chain_invalid")
            actions, resources, audiences = terminal.get("actions"), terminal.get("resources"), terminal.get("audience")
            if not all(isinstance(items, list) and items and all(isinstance(item, str) and item for item in items)
                       for items in (actions, resources, audiences)):
                raise _PolicyDenied("cross_layer_delegation_chain_invalid")
            expected_action, expected_resource = min(actions), min(resources)
            expected_audience = binding.audience
            if expected_audience not in audiences:
                raise _PolicyDenied("cross_layer_audience_not_delegated")
        if (
            identity.application_principal != request.principal.subject
            or binding.application_principal != request.principal.subject
            or identity.transport_peer_spiffe_id != binding.transport_peer_spiffe_id
            or identity.transport_connection_id != binding.transport_connection_id
            or identity.relay_policy_id != binding.relay_policy_id
            or identity.relay_policy_version != binding.relay_policy_version
            or binding.delegation_chain_digest != request.delegation_digest
            or binding.action != expected_action
            or binding.resource != expected_resource
            or binding.audience != expected_audience
            or not identity.binding_digest
            or not binding.binding_digest
        ):
            raise _PolicyDenied("cross_layer_identity_binding_mismatch")
        if not identity.svid_audience:
            raise _PolicyDenied("cross_layer_svid_evidence_incomplete")

    async def _load_principal_policy(self, principal: McpPrincipal) -> dict[str, Any]:
        policy = await self.ledger.get_principal_policy(
            tenant_id=principal.tenant_id,
            principal_id=principal.subject,
        )
        if not isinstance(policy, Mapping):
            raise _PolicyDenied("principal_policy_missing")
        authorities = policy.get("authority_subjects")
        capabilities = policy.get("capability_ceiling")
        approvers = policy.get("approver_subjects")
        organization_id = policy.get("organization_id")
        if (
            not isinstance(authorities, list)
            or any(not isinstance(item, str) or not item for item in authorities)
            or len(authorities) != len(set(authorities))
            or not isinstance(capabilities, list)
            or any(not isinstance(item, str) or not item for item in capabilities)
            or len(capabilities) != len(set(capabilities))
            or not isinstance(approvers, list)
            or any(not isinstance(item, str) or not item for item in approvers)
            or not isinstance(organization_id, str)
            or not organization_id
        ):
            raise EnterpriseAuthorizationError("tenant principal policy has an invalid schema")
        return {
            "authority_subjects": frozenset(authorities),
            "capability_ceiling": frozenset(capabilities),
            "approver_subjects": frozenset(approvers),
            "organization_id": organization_id,
            "updated_at": policy.get("updated_at"),
        }

    async def _verify_chain(
        self,
        *,
        principal: McpPrincipal,
        chain: tuple[Mapping[str, Any], ...],
        action: str,
        resource: str,
        audience: str,
    ) -> tuple[tuple[str, ...], tuple[str, ...], dict[str, Any], dict[str, Any], Mapping]:
        root_payload = chain[0].get("payload")
        terminal_payload = chain[-1].get("payload")
        if not isinstance(root_payload, Mapping) or not isinstance(terminal_payload, Mapping):
            raise _PolicyDenied("invalid_delegation_chain")
        root_issuer = root_payload.get("issuer")
        if not isinstance(root_issuer, str) or not root_issuer:
            raise _PolicyDenied("invalid_delegation_root")
        policy = await self._load_principal_policy(principal)
        if root_issuer not in policy["authority_subjects"]:
            raise _PolicyDenied("root_authority_not_approved")
        if action not in policy["capability_ceiling"]:
            raise _PolicyDenied("action_outside_principal_capability_ceiling")
        if terminal_payload.get("delegatee") != principal.subject:
            raise _PolicyDenied("delegation_subject_does_not_match_authenticated_agent")
        root_keys = await self.ledger.resolve_delegation_root_keys(
            tenant_id=principal.tenant_id,
            issuer=root_issuer,
        )
        verified_ids = verify_delegation_chain(
            chain,
            trusted_root_keys=root_keys,
            expected_root_issuer=root_issuer,
            expected_audience=audience,
            required_action=action,
            required_resource=resource,
            now=self.clock(),
            max_chain_length=16,
        )
        digests = tuple(delegation_digest(envelope) for envelope in chain)
        if len(digests) != len(verified_ids):
            raise EnterpriseAuthorizationError("delegation verifier returned an unexpected chain length")
        return verified_ids, digests, policy, dict(terminal_payload), root_keys

    async def _freshness(self, tenant_id: str):
        self._assert_executor_identity_current()
        consumer_keys = await self.ledger.get_active_revocation_consumer_keys(
            tenant_id=tenant_id,
            consumer_id=self.consumer_id,
        )
        if not consumer_keys:
            raise RevocationFreshnessError("ADAE execution workload is not an active revocation consumer")
        status = await self.ledger.get_revocation_freshness(
            tenant_id=tenant_id,
            consumer_id=self.consumer_id,
        )
        status.assert_fresh(
            max_cache_age_seconds=self.max_revocation_cache_age_seconds,
            now=self.clock(),
        )
        return status

    def _verification_record(
        self,
        *,
        request: McpActionRequest,
        policy: Mapping[str, Any],
        delegation_ids: tuple[str, ...],
        delegation_digests: tuple[str, ...],
        root_issuer: str,
        terminal: Mapping[str, Any],
    ) -> tuple[dict[str, Any], str]:
        identity = {
            "spiffe_id": self.executor_svid.spiffe_id.value,
            "trust_domain": self.executor_svid.spiffe_id.trust_domain,
            "svid_audience": list(self.executor_svid.audience),
            "svid_expires_at": int(self.executor_svid.expires_at.timestamp()),
            "svid_key_id": self.executor_svid.key_id,
            "svid_jti": self.executor_svid.jwt_id,
        }
        cross_layer_identity = request.cross_layer_identity
        cross_layer_binding = request.cross_layer_binding
        if (cross_layer_identity is None) != (cross_layer_binding is None):
            raise EnterpriseAuthorizationError("cross-layer receipt identity and delegation binding must be supplied together")
        if cross_layer_binding is not None and (
            cross_layer_binding.application_principal != request.principal.subject
            or cross_layer_identity.application_principal != request.principal.subject
            or cross_layer_binding.transport_peer_spiffe_id != cross_layer_identity.transport_peer_spiffe_id
            or cross_layer_binding.delegation_chain_digest != request.delegation_digest
            or cross_layer_identity.binding_digest == ""
        ):
            raise EnterpriseAuthorizationError("cross-layer receipt binding does not match the authenticated request")
        result_json = {
            "profile": "adae-mcp-authorization/1",
            "tenant_id": request.principal.tenant_id,
            "principal_subject": request.principal.subject,
            "oauth_client_id": request.principal.client_id,
            "organization_id": policy["organization_id"],
            "policy_updated_at": str(policy["updated_at"]),
            "policy_version": self.policy_version,
            "root_issuer": root_issuer,
            "delegation_ids": list(delegation_ids),
            "delegation_digests": list(delegation_digests),
            "delegation_digest": request.delegation_digest,
            "action": request.action,
            "resource": request.resource,
            "audience": request.audience,
            "argument_constraints_profile": (
                ARGUMENT_CONSTRAINTS_PROFILE if request.argument_constraints_chain is not None else None
            ),
            "argument_constraints_chain_jcs": (
                canonicalize_json([dict(item) for item in request.argument_constraints_chain]).decode("utf-8")
                if request.argument_constraints_chain is not None else None
            ),
            "argument_constraints_digests": (
                [sha256_json(dict(item)) for item in request.argument_constraints_chain]
                if request.argument_constraints_chain is not None else []
            ),
            "argument_constraints_digest": (
                sha256_json([dict(item) for item in request.argument_constraints_chain])
                if request.argument_constraints_chain is not None else None
            ),
            "amount_minor": request.amount_minor,
            "currency": request.currency or terminal.get("currency"),
            "executor_spiffe_id": self.executor_svid.spiffe_id.value,
            "cross_layer_identity": (
                {
                    "profile": "adae-transport-identity-binding/1",
                    "transport_peer_spiffe_id": cross_layer_identity.transport_peer_spiffe_id,
                    "application_principal": cross_layer_identity.application_principal,
                    "jwt_id": cross_layer_identity.jwt_id,
                    "svid_audience": list(cross_layer_identity.svid_audience),
                    "svid_expires_at": int(cross_layer_identity.svid_expires_at.timestamp()),
                    "transport_connection_id": cross_layer_identity.transport_connection_id,
                    "relay_policy_id": cross_layer_identity.relay_policy_id,
                    "relay_policy_version": cross_layer_identity.relay_policy_version,
                    "binding_digest": cross_layer_identity.binding_digest,
                }
                if cross_layer_identity is not None else None
            ),
            "cross_layer_binding": (
                {
                    "profile": cross_layer_binding.profile,
                    "transport_peer_spiffe_id": cross_layer_binding.transport_peer_spiffe_id,
                    "application_principal": cross_layer_binding.application_principal,
                    "root_principal": cross_layer_binding.root_principal,
                    "delegation_ids": list(cross_layer_binding.delegation_ids),
                    "delegation_chain_digest": cross_layer_binding.delegation_chain_digest,
                    "svid_jti": cross_layer_binding.svid_jti,
                    "svid_audience": list(cross_layer_binding.svid_audience),
                    "transport_connection_id": cross_layer_binding.transport_connection_id,
                    "relay_policy_id": cross_layer_binding.relay_policy_id,
                    "relay_policy_version": cross_layer_binding.relay_policy_version,
                    "audience": cross_layer_binding.audience,
                    "action": cross_layer_binding.action,
                    "resource": cross_layer_binding.resource,
                    "verified_at": cross_layer_binding.verified_at,
                    "binding_digest": cross_layer_binding.binding_digest,
                }
                if cross_layer_binding is not None else None
            ),
            "parameters": dict(request.parameters or {}),
            "parameters_digest": sha256_json(dict(request.parameters or {})),
        }
        result_digest = sha256_json(result_json)
        bundle_digest = sha256_json(
            {
                "request_id": request.request_id,
                "principal_subject": request.principal.subject,
                "delegation_digest": request.delegation_digest,
                "action": request.action,
                "resource": request.resource,
                "audience": request.audience,
                "argument_constraints_digest": (
                    sha256_json([dict(item) for item in request.argument_constraints_chain])
                    if request.argument_constraints_chain is not None else None
                ),
            }
        )
        verification = {
            "bundle_digest": bundle_digest,
            "profile_version": "adae-mcp-authorization/1",
            "trust_policy_version": self.policy_version,
            "result_digest": result_digest,
            "result_json": result_json,
            "spiffe_identity": identity,
        }
        return verification, result_digest

    @staticmethod
    def _safe_argument_constraints_digest(chain) -> str | None:
        if chain is None:
            return None
        try:
            return sha256_json([dict(item) for item in chain])
        except (TypeError, ValueError):
            # Invalid/non-canonical input must still produce a denial decision.
            return None

    def _decision(
        self,
        request: McpActionRequest,
        *,
        allowed: bool,
        reason: str | None,
        current_epoch: int = 0,
        acknowledged_epoch: int = 0,
        fresh: bool = False,
        evidence: Mapping[str, Any] | None = None,
        action_jti: str | None = None,
        action_digest: str | None = None,
    ) -> McpAuthorizationDecision:
        payload = {
            "request_id": request.request_id,
            "tenant_id": request.principal.tenant_id,
            "subject": request.principal.subject,
            "client_id": request.principal.client_id,
            "action": request.action,
            "resource": request.resource,
            "audience": request.audience,
            "delegation_digest": request.delegation_digest,
            "allowed": allowed,
            "reason": reason,
            "policy_version": self.policy_version,
            "revocation_current_epoch": current_epoch,
            "revocation_acknowledged_epoch": acknowledged_epoch,
            "revocation_fresh": fresh,
            "ledger_evidence": dict(evidence or {}),
            "cross_layer_identity_digest": (
                request.cross_layer_identity.binding_digest
                if request.cross_layer_identity is not None else None
            ),
            "cross_layer_binding_digest": (
                request.cross_layer_binding.binding_digest
                if request.cross_layer_binding is not None else None
            ),
            "argument_constraints_profile": (
                ARGUMENT_CONSTRAINTS_PROFILE if request.argument_constraints_chain is not None else None
            ),
            "argument_constraints_digest": (
                self._safe_argument_constraints_digest(request.argument_constraints_chain)
            ),
        }
        return McpAuthorizationDecision(
            allowed=allowed,
            decision_id=str(uuid.uuid4()),
            tenant_id=request.principal.tenant_id,
            subject=request.principal.subject,
            action=request.action,
            resource=request.resource,
            audience=request.audience,
            delegation_digest=request.delegation_digest,
            evidence_digest=sha256_json(payload),
            policy_version=self.policy_version,
            revocation_current_epoch=current_epoch,
            revocation_acknowledged_epoch=acknowledged_epoch,
            revocation_fresh=fresh,
            reason=reason,
            action_jti=action_jti,
            action_digest=action_digest,
        )

    async def authorize_action(self, request: McpActionRequest) -> McpAuthorizationDecision:
        try:
            self._assert_cross_layer_binding(request)
            await self._refresh_executor_identity()
            if (
                isinstance(request.amount_minor, bool)
                or not isinstance(request.amount_minor, int)
                or request.amount_minor < 0
                or request.amount_minor > 10**24 - 1
            ):
                raise _PolicyDenied("invalid_action_amount")
            if request.currency is not None and (
                not isinstance(request.currency, str)
                or len(request.currency) != 3
                or not request.currency.isascii()
                or not request.currency.isalpha()
                or not request.currency.isupper()
            ):
                raise _PolicyDenied("invalid_action_currency")
            if request.amount_minor > 0 and not request.currency:
                raise _PolicyDenied("action_currency_required")
            verified_ids, digests, policy, terminal, root_keys = await self._verify_chain(
                principal=request.principal,
                chain=request.delegation_chain,
                action=request.action,
                resource=request.resource,
                audience=request.audience,
            )
            if request.argument_constraints_chain is None:
                if self.require_argument_constraints:
                    raise _PolicyDenied("argument_constraints_profile_required")
            else:
                try:
                    verify_argument_constraints_chain(
                        request.delegation_chain,
                        request.argument_constraints_chain,
                        trusted_root_keys=root_keys,
                        tool_name=request.action,
                        arguments=dict(request.parameters or {}),
                    )
                except ArgumentConstraintError as exc:
                    raise _PolicyDenied("argument_constraints_invalid_or_denied") from exc
            if not request.delegatee_proof:
                raise _PolicyDenied("delegatee_proof_required")
            try:
                pop = verify_delegatee_proof(
                    request.delegatee_proof,
                    delegatee_key=terminal["delegatee_signing_key"],
                    audience=self.pop_audience,
                    tenant_id=request.principal.tenant_id,
                    action={
                        "action": request.action,
                        "resource": request.resource,
                        "audience": request.audience,
                        "amount_minor": request.amount_minor,
                        "currency": request.currency,
                        "parameters": dict(request.parameters or {}),
                    },
                    chain_digests=list(digests),
                    cnf_x5t_s256=request.principal.cnf_x5t_s256,
                    now=self.clock(),
                )
            except CrossLayerBindingError as exc:
                raise _PolicyDenied("delegatee_proof_invalid") from exc
            chain_currency = terminal.get("currency")
            if request.currency is not None and request.currency != chain_currency:
                raise _PolicyDenied("action_currency_exceeds_delegation")
            if request.amount_minor > 0 and request.currency != chain_currency:
                raise _PolicyDenied("action_currency_exceeds_delegation")
            chain = request.delegation_chain
            dependencies = _chain_dependencies(chain, root_keys)
            expiry = min(e["payload"]["expires_at"] for e in chain)
            proof = None
            if self.attestation is not None:
                if not self.executor_svid.issuer_digest:
                    raise ValueError("verified executor issuer digest required")
                dependencies.add(self.executor_svid.issuer_digest)
                proof, deadline, extra = await attest(self.attestation, request, digests, root_keys, self.clock())
                expiry = min(expiry, deadline)
                dependencies.update(extra)
            status = await self._freshness(request.principal.tenant_id)
            subjects = sorted(
                {item.digest for item in chain_revocation_subjects(request.delegation_chain)}
                | {principal_subject_digest(self.consumer_id)}
            )
            revoked = await self.ledger.get_effective_revoked_subjects(
                tenant_id=request.principal.tenant_id,
                subject_digests=sorted(set(subjects) | dependencies),
            )
            if revoked:
                return self._decision(
                    request,
                    allowed=False,
                    reason="delegation_revoked",
                    current_epoch=status.current_epoch,
                    acknowledged_epoch=status.acknowledged_epoch,
                    fresh=True,
                    evidence={"revoked_subjects": sorted(revoked)},
                )
            if request.revocation_epoch is None or request.revocation_epoch_observed_at is None:
                return self._decision(
                    request,
                    allowed=False,
                    reason="revocation_epoch_required",
                    current_epoch=status.current_epoch,
                    acknowledged_epoch=status.acknowledged_epoch,
                    fresh=True,
                )
            epoch_claim = RevocationEpochClaim(
                epoch=request.revocation_epoch,
                observed_at=request.revocation_epoch_observed_at,
            )
            verification, result_digest = self._verification_record(
                request=request,
                policy=policy,
                delegation_ids=verified_ids,
                delegation_digests=digests,
                root_issuer=str(request.delegation_chain[0]["payload"]["issuer"]),
                terminal=terminal,
            )
            parameters = dict(request.parameters or {})
            action_record = {
                "jti": str(uuid.uuid4()),
                "expires_at": expiry,
                "dependency_digests": sorted(dependencies),
                "attestation": proof,
                "revocation_checkpoint": {"epoch": status.current_epoch, "event_digest": status.latest_event_digest},
                "agent_id": request.principal.subject,
                "delegation_digest": digests[-1],
                "amount_minor": request.amount_minor,
                "currency": request.currency or chain_currency,
                "action": request.action,
                "resource": request.resource,
                "audience": request.audience,
                "principal_subject": request.principal.subject,
                "oauth_client_id": request.principal.client_id,
                "request_id": request.request_id,
                "parameters": parameters,
                "parameters_digest": sha256_json(parameters),
            }
            verification["request_binding"] = {
                "profile": "adae-request-binding/1",
                "pop_method": "delegatee-jws",
                "pop_jti": pop["jti"],
                "token_cnf_x5t_s256": request.principal.cnf_x5t_s256,
                "application_principal": terminal["delegatee"],
            }
            extra_subjects = [principal_subject_digest(self.consumer_id)]
            if request.cross_layer_identity is not None:
                extra_subjects.append(principal_subject_digest(request.cross_layer_identity.transport_peer_spiffe_id))
            try:
                receipt = await self.ledger.consume_authorized_action(
                    tenant_id=request.principal.tenant_id,
                    nonce="pop:" + pop["jti"],
                    nonce_expires_at=datetime.fromtimestamp(pop["exp"], tz=UTC) + timedelta(seconds=1),
                    action=action_record,
                    delegation_chain=list(request.delegation_chain),
                    consumer_id=self.consumer_id,
                    verification=verification,
                    epoch_claim=epoch_claim,
                    extra_subjects=tuple(set(extra_subjects) | dependencies),
                    now=self.clock(),
                    liability_statements=request.liability_statements,
                )
            except RequestDenied as exc:
                if exc.reason != COUNT_HOLDER_DENIED:
                    raise
                return self._decision(
                    request,
                    allowed=False,
                    reason=COUNT_HOLDER_DENIED,
                    current_epoch=status.current_epoch,
                    acknowledged_epoch=status.acknowledged_epoch,
                    fresh=True,
                )
            return self._decision(
                request,
                allowed=True,
                reason=None,
                current_epoch=status.current_epoch,
                acknowledged_epoch=status.acknowledged_epoch,
                fresh=True,
                evidence={"receipt": receipt, "result_digest": result_digest},
                action_jti=receipt["action_jti"],
                action_digest=receipt["action_digest"],
            )
        except _PolicyDenied as exc:
            return self._decision(request, allowed=False, reason=str(exc))
        except ReplayDetected:
            return self._decision(request, allowed=False, reason="replay_detected")
        except (DelegationChainError, ValueError):
            return self._decision(request, allowed=False, reason="invalid_or_unauthorized_delegation")
        except (LedgerRejected, RevocationFreshnessError) as exc:
            ledger_reason = getattr(exc, "reason", None)
            reason = (
                ledger_reason
                if isinstance(ledger_reason, str) and ledger_reason not in {"ledger_rejected"}
                else "revocation_or_atomic_ledger_rejection"
            )
            try:
                status = await self.ledger.get_revocation_freshness(
                    tenant_id=request.principal.tenant_id,
                    consumer_id=self.consumer_id,
                )
                return self._decision(
                    request,
                    allowed=False,
                    reason=reason,
                    current_epoch=status.current_epoch,
                    acknowledged_epoch=status.acknowledged_epoch,
                    fresh=False,
                )
            except Exception:  # noqa: BLE001 - infrastructure failures must not produce an allow
                return self._decision(
                    request,
                    allowed=False,
                    reason=reason,
                )

    async def check_revocation(self, request: McpRevocationRequest) -> McpRevocationStatus:
        now = self.clock()
        try:
            self._assert_cross_layer_binding(request)
            await self._refresh_executor_identity()
            terminal = request.delegation_chain[-1]["payload"]
            actions = terminal.get("actions")
            resources = terminal.get("resources")
            audiences = terminal.get("audience")
            if not all(isinstance(values, list) and values for values in (actions, resources, audiences)):
                raise _PolicyDenied("invalid_delegation_chain")
            action = min(actions)
            resource = min(resources)
            audience = (
                request.cross_layer_binding.audience
                if request.cross_layer_binding is not None else min(audiences)
            )
            if audience not in audiences:
                raise _PolicyDenied("cross_layer_audience_not_delegated")
            _verified_ids, digests, _policy, _terminal, root_keys = await self._verify_chain(
                principal=request.principal,
                chain=request.delegation_chain,
                action=action,
                resource=resource,
                audience=audience,
            )
            chain = request.delegation_chain
            dependencies = _chain_dependencies(chain, root_keys)
            if self.attestation is not None:
                if not self.executor_svid.issuer_digest:
                    raise ValueError("verified executor issuer digest required")
                dependencies.add(self.executor_svid.issuer_digest)
                access = McpActionRequest(
                    principal=request.principal, action=action, resource=resource, audience=audience,
                    delegation_chain=chain, delegation_digest=request.delegation_digest, request_id=request.request_id)
                _, _, extra = await attest(self.attestation, access, digests, root_keys, now)
                dependencies.update(extra)
            status = await self._freshness(request.principal.tenant_id)
            subjects = {item.digest for item in chain_revocation_subjects(request.delegation_chain)}
            subjects.update(digests)
            subjects.add(principal_subject_digest(self.consumer_id))
            if request.cross_layer_identity is not None:
                subjects.add(principal_subject_digest(request.cross_layer_identity.transport_peer_spiffe_id))
            revoked = await self.ledger.get_effective_revoked_subjects(
                tenant_id=request.principal.tenant_id,
                subject_digests=sorted(subjects | dependencies),
            )
            return McpRevocationStatus(
                tenant_id=request.principal.tenant_id,
                subject=request.principal.subject,
                delegation_digest=request.delegation_digest,
                state="revoked" if revoked else "clear",
                current_epoch=status.current_epoch,
                acknowledged_epoch=status.acknowledged_epoch,
                fresh=True,
                checked_at=status.checked_at.isoformat(),
                reason="delegation_revoked" if revoked else None,
            )
        except (_PolicyDenied, DelegationChainError, ValueError):
            return McpRevocationStatus(
                tenant_id=request.principal.tenant_id,
                subject=request.principal.subject,
                delegation_digest=request.delegation_digest,
                state="unknown",
                current_epoch=0,
                acknowledged_epoch=0,
                fresh=False,
                checked_at=now.isoformat(),
                reason="delegation_or_policy_verification_failed",
            )
        except (LedgerRejected, RevocationFreshnessError):
            try:
                status = await self.ledger.get_revocation_freshness(
                    tenant_id=request.principal.tenant_id,
                    consumer_id=self.consumer_id,
                )
                return McpRevocationStatus(
                    tenant_id=request.principal.tenant_id,
                    subject=request.principal.subject,
                    delegation_digest=request.delegation_digest,
                    state="unknown",
                    current_epoch=status.current_epoch,
                    acknowledged_epoch=status.acknowledged_epoch,
                    fresh=False,
                    checked_at=status.checked_at.isoformat(),
                    reason="revocation_state_stale_or_incomplete",
                )
            except Exception:  # noqa: BLE001 - infrastructure failures must remain unknown
                return McpRevocationStatus(
                    tenant_id=request.principal.tenant_id,
                    subject=request.principal.subject,
                    delegation_digest=request.delegation_digest,
                    state="unknown",
                    current_epoch=0,
                    acknowledged_epoch=0,
                    fresh=False,
                    checked_at=now.isoformat(),
                    reason="revocation_backend_unavailable",
                )
