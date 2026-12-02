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



# ---------------------------------------------------------------------------
# Hardening v1: dual-layer request binding enforced on the single request path.
# ---------------------------------------------------------------------------

DELEGATEE_PROOF_TYP = "adae-delegatee-pop+jws"
DELEGATEE_PROOF_PROFILE = "adae-delegatee-pop/1"


@dataclass(frozen=True)
class VerifiedRequestBinding:
    """The transport, workload, token and application identities agree."""

    tenant_id: str
    transport_spiffe_id: str
    transport_cert_thumbprint: str | None
    application_principal: str
    delegatee_key_thumbprint: str
    pop_method: str
    pop_nonce: str
    token_subject: str | None
    binding_digest: str

    def evidence(self) -> dict[str, Any]:
        return {
            "profile": "adae-request-binding/1",
            "tenant_id": self.tenant_id,
            "transport_spiffe_id": self.transport_spiffe_id,
            "transport_cert_thumbprint": self.transport_cert_thumbprint,
            "application_principal": self.application_principal,
            "delegatee_key_thumbprint": self.delegatee_key_thumbprint,
            "pop_method": self.pop_method,
            "token_subject": self.token_subject,
            "binding_digest": self.binding_digest,
        }


def _b64url(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64url(value: str) -> bytes:
    import base64

    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if _b64url(raw) != value:
        raise CrossLayerBindingError("non-canonical base64url")
    return raw


def request_digest(*, tenant_id: str, action: Mapping[str, Any], chain_digests: Sequence[str]) -> str:
    """Digest of what the delegatee proves possession for (one exact action)."""
    return sha256_json({
        "tenant_id": tenant_id,
        "action": action.get("action"), "resource": action.get("resource"), "audience": action.get("audience"),
        "amount_minor": action.get("amount_minor", 0), "currency": action.get("currency"),
        "parameters_digest": sha256_json(dict(action.get("parameters") or {})),
        "chain": list(chain_digests),
    })


def create_delegatee_proof(
    *, signer: Any, audience: str, tenant_id: str, action: Mapping[str, Any], chain_digests: Sequence[str],
    cnf_x5t_s256: str | None = None, now: datetime | None = None, nonce: str | None = None,
) -> str:
    """Detached-context EdDSA proof by the terminal delegatee's signing key (PoP)."""
    import secrets

    from .canonical_json import canonicalize_json

    current = int((now or datetime.now(UTC)).timestamp())
    header = {"alg": "EdDSA", "kid": signer.kid, "typ": DELEGATEE_PROOF_TYP}
    payload = {
        "profile": DELEGATEE_PROOF_PROFILE, "aud": audience, "tenant_id": tenant_id,
        "request_digest": request_digest(tenant_id=tenant_id, action=action, chain_digests=chain_digests),
        "cnf": {"x5t#S256": cnf_x5t_s256} if cnf_x5t_s256 else None,
        "jti": nonce or secrets.token_urlsafe(24), "iat": current, "exp": current + 60,
    }
    signing_input = f"{_b64url(canonicalize_json(header))}.{_b64url(canonicalize_json(payload))}"
    return f"{signing_input}.{_b64url(signer.sign(signing_input.encode('ascii')))}"


def verify_delegatee_proof(
    proof: str, *, delegatee_key: Mapping[str, Any], audience: str, tenant_id: str,
    action: Mapping[str, Any], chain_digests: Sequence[str], cnf_x5t_s256: str | None = None,
    now: datetime | None = None, max_age_seconds: int = 60,
) -> dict[str, Any]:
    """Verify the PoP proof; returns its payload (``jti`` is the one-time nonce)."""
    import json

    from .canonical_json import canonicalize_json
    from .trust import ed25519_public_key_from_jwk

    if not isinstance(proof, str) or proof.count(".") != 2 or len(proof) > 8192:
        raise CrossLayerBindingError("delegatee proof must be a compact JWS")
    h, p, s = proof.split(".")
    try:
        header, payload, signature = json.loads(_unb64url(h)), json.loads(_unb64url(p)), _unb64url(s)
    except (ValueError, json.JSONDecodeError) as exc:
        raise CrossLayerBindingError("delegatee proof is malformed") from exc
    if header != {"alg": "EdDSA", "kid": delegatee_key.get("kid"), "typ": DELEGATEE_PROOF_TYP}:
        raise CrossLayerBindingError("delegatee proof header must be EdDSA by the terminal delegatee key")
    if canonicalize_json(header) != _unb64url(h) or canonicalize_json(payload) != _unb64url(p):
        raise CrossLayerBindingError("delegatee proof must be JCS-encoded")
    try:
        ed25519_public_key_from_jwk(delegatee_key).verify(signature, f"{h}.{p}".encode("ascii"))
    except Exception as exc:
        raise CrossLayerBindingError("delegatee proof signature did not verify") from exc
    current = int((now or datetime.now(UTC)).timestamp())
    expected_fields = {"profile", "aud", "tenant_id", "request_digest", "cnf", "jti", "iat", "exp"}
    if not isinstance(payload, dict) or set(payload) != expected_fields or payload["profile"] != DELEGATEE_PROOF_PROFILE:
        raise CrossLayerBindingError("delegatee proof payload has missing or unknown fields")
    if payload["aud"] != audience or payload["tenant_id"] != tenant_id:
        raise CrossLayerBindingError("delegatee proof audience or tenant mismatch")
    if payload["request_digest"] != request_digest(tenant_id=tenant_id, action=action, chain_digests=chain_digests):
        raise CrossLayerBindingError("delegatee proof does not cover this exact request")
    iat, exp = payload["iat"], payload["exp"]
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (iat, exp)) \
            or iat > current + 5 or exp <= current or exp - iat > max_age_seconds or current - iat > max_age_seconds:
        raise CrossLayerBindingError("delegatee proof is expired or not yet valid")
    proof_cnf = (payload["cnf"] or {}).get("x5t#S256") if isinstance(payload["cnf"], dict) else None
    if cnf_x5t_s256 is not None and proof_cnf != cnf_x5t_s256:
        raise CrossLayerBindingError("delegatee proof is not bound to the presenting certificate")
    if not isinstance(payload["jti"], str) or not 22 <= len(payload["jti"]) <= 128:
        raise CrossLayerBindingError("delegatee proof jti must be 22..128 characters")
    return payload


def verify_request_binding(
    *,
    tenant_id: str,
    transport_spiffe_id: str,
    transport_cert_thumbprint: str | None,
    terminal_payload: Mapping[str, Any],
    pop_method: str,
    pop_nonce: str,
    svid: VerifiedSpiffeJwtSvid | None = None,
    access_token_claims: Mapping[str, Any] | None = None,
    require_certificate_bound_token: bool = True,
    principal_workloads: Iterable[str] = (),
    now: datetime | None = None,
) -> VerifiedRequestBinding:
    """Enforce that network identity, workload identity, token and delegation agree.

    * the JWT-SVID (if presented) names the mTLS peer;
    * the access token (if presented) is RFC 8705 certificate-bound to the peer
      certificate (``cnf.x5t#S256``) and carries no conflicting tenant;
    * the final delegatee is the mTLS peer SPIFFE ID or a workload registered for
      that principal;
    * proof of possession (``pop_method``) was already verified with the terminal
      delegatee's signing key by the caller of this function.
    """
    current = now or datetime.now(UTC)
    peer = parse_spiffe_id(transport_spiffe_id).value
    if svid is not None:
        if not isinstance(svid, VerifiedSpiffeJwtSvid):
            raise CrossLayerBindingError("JWT-SVID must be cryptographically verified")
        if svid.spiffe_id.value != peer:
            raise CrossLayerBindingError("JWT-SVID subject does not match the mTLS peer")
        if svid.expires_at <= current:
            raise CrossLayerBindingError("JWT-SVID has expired")
    token_subject = None
    if access_token_claims is not None:
        cnf = access_token_claims.get("cnf")
        bound = cnf.get("x5t#S256") if isinstance(cnf, Mapping) else None
        if (require_certificate_bound_token or bound is not None) and (
            not transport_cert_thumbprint or bound != transport_cert_thumbprint
        ):
            raise CrossLayerBindingError("access token is not certificate-bound to the mTLS peer (RFC 8705)")
        claimed_tenant = access_token_claims.get("tenant_id")
        if claimed_tenant is not None and claimed_tenant != tenant_id:
            raise CrossLayerBindingError("token tenant claim conflicts with the peer trust-domain tenant")
        token_subject = access_token_claims.get("sub")
    delegatee = terminal_payload.get("delegatee")
    if delegatee != peer and peer not in set(principal_workloads):
        raise CrossLayerBindingError("final delegatee is not the mTLS peer or a workload registered for it")
    if token_subject is not None and token_subject not in {delegatee, peer}:
        raise CrossLayerBindingError("token subject is neither the final delegatee nor the peer workload")
    from .trust import jwk_thumbprint

    key_thumbprint = jwk_thumbprint(terminal_payload["delegatee_signing_key"])
    material = {
        "tenant_id": tenant_id, "peer": peer, "cert": transport_cert_thumbprint, "delegatee": delegatee,
        "delegatee_key": key_thumbprint, "pop_method": pop_method, "pop_nonce": pop_nonce, "sub": token_subject,
    }
    return VerifiedRequestBinding(
        tenant_id=tenant_id, transport_spiffe_id=peer, transport_cert_thumbprint=transport_cert_thumbprint,
        application_principal=str(delegatee), delegatee_key_thumbprint=key_thumbprint, pop_method=pop_method,
        pop_nonce=pop_nonce, token_subject=token_subject, binding_digest=sha256_json(material),
    )
