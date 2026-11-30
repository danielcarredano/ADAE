from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .canonical_json import sha256_json
from .delegation import verify_delegation_chain
from .interop import VerifiedSpiffeJwtSvid, parse_spiffe_id


class CrossLayerBindingError(ValueError):
    """Network identity and application delegation are not validly bound."""


@dataclass(frozen=True)
class VerifiedCrossLayerBinding:
    profile: str
    transport_peer_spiffe_id: str
    application_principal: str
    root_principal: str
    delegation_ids: tuple[str, ...]
    delegation_chain_digest: str
    svid_jti: str | None
    svid_audience: tuple[str, ...]
    transport_connection_id: str
    relay_policy_id: str
    relay_policy_version: str
    audience: str
    action: str
    resource: str
    verified_at: int
    binding_digest: str


def verify_cross_layer_binding(
    *,
    transport_peer_spiffe_id: str,
    transport_connection_id: str,
    verified_svid: VerifiedSpiffeJwtSvid,
    expected_svid_audience: str,
    delegation_chain: Sequence[Mapping[str, Any]],
    trusted_root_keys: Mapping[str, Mapping[str, Any]],
    expected_root_issuer: str,
    application_audience: str,
    action: str,
    resource: str,
    relay_policy: Mapping[str, Iterable[str]],
    relay_policy_id: str,
    relay_policy_version: str,
    now: datetime | None = None,
) -> VerifiedCrossLayerBinding:
    """Bind an authenticated mTLS peer to a separately verified app delegation.

    transport_peer_spiffe_id MUST come from the live, authenticated TLS
    connection's peer certificate SAN, not an HTTP header or request claim.
    verified_svid MUST be returned by verify_jwt_svid using an authenticated
    SPIFFE bundle. relay_policy MUST be loaded from trusted server-side policy.
    This function does not authenticate TLS itself and Python object types are
    not an unforgeable security boundary.
    """
    if not isinstance(verified_svid, VerifiedSpiffeJwtSvid):
        raise CrossLayerBindingError("verified JWT-SVID object is required")
    current = now or datetime.now(UTC)
    if current.tzinfo is None or verified_svid.expires_at.tzinfo is None:
        raise ValueError("now and JWT-SVID expiry must be timezone-aware")
    if current >= verified_svid.expires_at:
        raise CrossLayerBindingError("JWT-SVID has expired")
    for value, name in (
        (transport_connection_id, "transport_connection_id"),
        (expected_svid_audience, "expected_svid_audience"),
        (relay_policy_id, "relay_policy_id"),
        (relay_policy_version, "relay_policy_version"),
        (application_audience, "application_audience"),
        (action, "action"),
        (resource, "resource"),
    ):
        if not isinstance(value, str) or not value:
            raise CrossLayerBindingError(f"{name} must be a non-empty string")
    try:
        peer = parse_spiffe_id(transport_peer_spiffe_id).value
    except Exception as exc:
        raise CrossLayerBindingError("transport peer is not a valid SPIFFE ID") from exc
    if verified_svid.spiffe_id.value != peer:
        raise CrossLayerBindingError("JWT-SVID subject does not match authenticated TLS peer")
    if expected_svid_audience not in verified_svid.audience:
        raise CrossLayerBindingError("JWT-SVID is not issued for this transport service")
    if not isinstance(relay_policy, Mapping):
        raise CrossLayerBindingError("trusted relay policy mapping is required")

    try:
        delegation_ids = verify_delegation_chain(
            delegation_chain,
            trusted_root_keys=trusted_root_keys,
            expected_root_issuer=expected_root_issuer,
            expected_audience=application_audience,
            required_action=action,
            required_resource=resource,
            now=now,
        )
    except Exception as exc:
        raise CrossLayerBindingError("application delegation chain did not verify") from exc

    root_principal = delegation_chain[0]["payload"]["issuer"]
    application_principal = delegation_chain[-1]["payload"]["delegatee"]
    permitted_principals = relay_policy.get(peer)
    if permitted_principals is None:
        raise CrossLayerBindingError("transport peer has no explicit application identity binding")
    if isinstance(permitted_principals, (str, bytes)):
        raise CrossLayerBindingError("relay policy principals must be a collection, not a string")
    permitted = set(permitted_principals)
    if any(not isinstance(item, str) or not item for item in permitted):
        raise CrossLayerBindingError("relay policy contains an invalid application principal")
    if application_principal not in permitted:
        raise CrossLayerBindingError("transport peer is not authorized to relay this application principal")

    chain_digest = sha256_json(list(delegation_chain))
    binding = {
        "profile": "adae-cross-layer-binding/1",
        "transport_peer_spiffe_id": peer,
        "application_principal": application_principal,
        "root_principal": root_principal,
        "delegation_ids": list(delegation_ids),
        "delegation_chain_digest": chain_digest,
        "svid_jti": verified_svid.jwt_id,
        "svid_audience": list(verified_svid.audience),
        "transport_connection_id": transport_connection_id,
        "relay_policy_id": relay_policy_id,
        "relay_policy_version": relay_policy_version,
        "audience": application_audience,
        "action": action,
        "resource": resource,
        "verified_at": int(current.timestamp()),
    }
    return VerifiedCrossLayerBinding(
        profile=binding["profile"],
        transport_peer_spiffe_id=peer,
        application_principal=application_principal,
        root_principal=root_principal,
        delegation_ids=tuple(delegation_ids),
        delegation_chain_digest=chain_digest,
        svid_jti=verified_svid.jwt_id,
        svid_audience=tuple(verified_svid.audience),
        transport_connection_id=transport_connection_id,
        relay_policy_id=relay_policy_id,
        relay_policy_version=relay_policy_version,
        audience=application_audience,
        action=action,
        resource=resource,
        verified_at=binding["verified_at"],
        binding_digest=sha256_json(binding),
    )

