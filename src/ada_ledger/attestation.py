"""Production host contract. All material comes from tenant policy and the live TLS session."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Protocol

from .binding import verify_cross_layer_binding
from .interop import VerifiedSpiffeJwtSvid
from .responsibility import verify_responsibility_record
from .trust import trust_anchor_subject_digest

if TYPE_CHECKING:
    from .mcp_server import McpActionRequest, McpPrincipal


@dataclass(frozen=True)
class Peer:
    spiffe_id: str
    connection_id: str
    svid: VerifiedSpiffeJwtSvid
    audience: str
    relay_policy: Mapping[str, Sequence[str]]
    policy_id: str
    policy_version: str
    # Verified issuer/identity dependencies under the tenant revocation registry.
    dependency_digests: tuple[str, ...]

    def check(self, subject: str, now: datetime) -> None:
        allowed = self.relay_policy.get(self.spiffe_id, ())
        if (
            not self.connection_id
            or not isinstance(self.svid, VerifiedSpiffeJwtSvid)
            or self.svid.spiffe_id.value != self.spiffe_id
            or self.svid.expires_at <= now
            or self.audience not in self.svid.audience
            or not self.policy_id
            or not self.policy_version
            or isinstance(allowed, (str, bytes))
            or subject not in allowed
        ):
            raise ValueError("peer is not authenticated for this principal")
        if not self.dependency_digests or not all(
            re.fullmatch(r"[a-f0-9]{64}", d) for d in self.dependency_digests
        ):
            raise ValueError("verified workload dependencies required")


@dataclass(frozen=True)
class HopAcceptance:
    record: Mapping[str, Any]
    principal_keys: Mapping[str, Mapping[str, Mapping[str, Any]]]
    authority_basis_digest: str
    terms_digest: str
    terms_version: str


class HostAttestation(Protocol):
    async def peer(self, principal: McpPrincipal) -> Peer:
        """Read the immediate peer from the authenticated request context, never headers."""
        ...

    async def acceptance(self, tenant_id: str, delegation_digest: str) -> HopAcceptance:
        """Resolve signed records and independently trusted tenant policy for this hop."""
        ...


async def attest(
    host: HostAttestation,
    request: McpActionRequest,
    digests: Sequence[str],
    root_keys: Mapping[str, Mapping[str, Any]],
    now: datetime,
) -> tuple[dict[str, Any], int, set[str]]:
    chain = request.delegation_chain
    issuer = chain[0]["payload"]["issuer"]
    peer = await host.peer(request.principal)
    peer.check(request.principal.subject, now)
    binding = verify_cross_layer_binding(
        transport_peer_spiffe_id=peer.spiffe_id,
        transport_connection_id=peer.connection_id,
        verified_svid=peer.svid,
        expected_svid_audience=peer.audience,
        delegation_chain=chain,
        trusted_root_keys=root_keys,
        expected_root_issuer=issuer,
        application_audience=request.audience,
        action=request.action,
        resource=request.resource,
        relay_policy=peer.relay_policy,
        relay_policy_id=peer.policy_id,
        relay_policy_version=peer.policy_version,
        now=now,
    )
    expiry = int(peer.svid.expires_at.timestamp())
    records = []
    deps = set(peer.dependency_digests)
    if not peer.svid.issuer_digest:
        raise ValueError("verified peer issuer digest required")
    deps.add(peer.svid.issuer_digest)
    for i, digest in enumerate(digests):
        item = await host.acceptance(request.principal.tenant_id, digest)
        verified = verify_responsibility_record(
            item.record,
            trusted_principal_keys=item.principal_keys,
            delegation_chain=chain[: i + 1],
            trusted_root_keys=root_keys,
            expected_root_issuer=issuer,
            expected_tenant_id=request.principal.tenant_id,
            expected_audience=request.audience,
            expected_authority_basis_digest=item.authority_basis_digest,
            current_terms_digest=item.terms_digest,
            current_terms_version=item.terms_version,
            now=now,
        )
        if (
            verified.delegation_digest != digest
            or request.action not in verified.permitted_actions
            or request.resource not in verified.resources
        ):
            raise ValueError("responsibility acceptance does not authorize the request")
        for principal, field in (
            (verified.delegator_principal, "delegator_signature"),
            (verified.delegatee_principal, "delegatee_acceptance"),
        ):
            deps.add(
                trust_anchor_subject_digest(
                    item.principal_keys[principal][item.record[field]["kid"]]
                )[7:]
            )
        records.append(dict(item.record))
        expiry = min(expiry, item.record["statement"]["valid_until"])
    payload = asdict(binding)
    payload["delegation_ids"] = list(payload["delegation_ids"])
    payload["svid_audience"] = list(payload["svid_audience"])
    return (
        {"binding_digest": payload.pop("binding_digest"), "binding": payload, "responsibilities": records, "chain": list(chain)},
        expiry,
        deps,
    )
