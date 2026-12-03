from __future__ import annotations

import base64
import hashlib
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

from .canonical_json import canonicalize_json, parse_json_strict


class InteropCredentialError(ValueError):
    """An external workload identity or delegation credential is invalid."""


@dataclass(frozen=True)
class SpiffeId:
    trust_domain: str
    path: str

    @property
    def value(self) -> str:
        return f"spiffe://{self.trust_domain}{self.path}"


@dataclass(frozen=True)
class VerifiedSpiffeJwtSvid:
    spiffe_id: SpiffeId
    audience: tuple[str, ...]
    expires_at: datetime
    key_id: str | None
    algorithm: str
    jwt_id: str | None
    claims: Mapping[str, Any]
    issuer_digest: str | None = None


class VerifiedSpiffeJwtSvidProvider(Protocol):
    """Host adapter that fetches and verifies a fresh workload JWT-SVID per operation."""

    async def get_verified_svid(self) -> VerifiedSpiffeJwtSvid: ...


@dataclass(frozen=True)
class OAuth8693Actor:
    subject: str
    issuer: str | None
    identity_claims: Mapping[str, Any]


@dataclass(frozen=True)
class OAuth8693Context:
    subject: OAuth8693Actor
    current_actor: OAuth8693Actor | None
    prior_actors: tuple[OAuth8693Actor, ...]
    authorized_actor: OAuth8693Actor | None
    audience: tuple[str, ...]
    scopes: tuple[str, ...]



def _decode_compact_jws_segment(segment: str) -> bytes:
    if not segment or not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        raise InteropCredentialError("JWT-SVID contains a non-canonical base64url segment")
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    try:
        decoded = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except Exception as exc:
        raise InteropCredentialError("JWT-SVID contains invalid base64url") from exc
    encoded = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if encoded != segment:
        raise InteropCredentialError("JWT-SVID contains a non-canonical base64url segment")
    return decoded


_SPIFFE_DOMAIN = re.compile(r"^[a-z0-9._-]{1,255}$")
_SPIFFE_PATH_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")
_SPIFFE_JWT_ALGORITHMS = frozenset({
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512",
    "PS256", "PS384", "PS512",
})


def parse_spiffe_id(value: str) -> SpiffeId:
    """Parse a SPIFFE ID under the stable SPIFFE ID URI constraints."""
    if not isinstance(value, str) or not value:
        raise InteropCredentialError("SPIFFE ID must be a non-empty string")
    try:
        encoded = value.encode("ascii", errors="strict")
    except UnicodeEncodeError as exc:
        raise InteropCredentialError("SPIFFE ID must contain only ASCII URI characters") from exc
    if len(encoded) > 2048:
        raise InteropCredentialError("SPIFFE ID exceeds the 2048-byte interoperability limit")
    if "?" in value or "#" in value or "%" in value:
        raise InteropCredentialError("SPIFFE ID cannot contain query, fragment, or percent encoding")
    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        raise InteropCredentialError("SPIFFE ID URI syntax is invalid") from exc
    if parsed.scheme.lower() != "spiffe" or not parsed.netloc:
        raise InteropCredentialError("SPIFFE ID must use the spiffe:// scheme and a trust domain")
    domain = parsed.netloc
    if not _SPIFFE_DOMAIN.fullmatch(domain) or domain != domain.lower():
        raise InteropCredentialError("SPIFFE trust domain must be lowercase and use [a-z0-9._-]")
    path = parsed.path
    if path:
        if not path.startswith("/") or path.endswith("/"):
            raise InteropCredentialError("SPIFFE path must be absolute and must not end with '/'")
        segments = path[1:].split("/")
        if any(not segment or segment in {".", ".."} or not _SPIFFE_PATH_SEGMENT.fullmatch(segment)
               for segment in segments):
            raise InteropCredentialError("SPIFFE path contains an invalid segment")
    return SpiffeId(trust_domain=domain, path=path)


def verify_jwt_svid(
    token: str,
    *,
    trust_domain: str,
    bundle: Mapping[str, Any],
    audience: str,
    now: datetime | None = None,
    leeway_seconds: int = 30,
) -> VerifiedSpiffeJwtSvid:
    """Verify a JWT-SVID against an explicitly trusted SPIFFE bundle.

    The caller must obtain and authenticate the bundle out of band or through
    SPIFFE federation. The function never discovers a bundle URL from the token.
    """
    if not isinstance(token, str) or not token or len(token) > 16384:
        raise InteropCredentialError("JWT-SVID is missing or too large")
    if not isinstance(audience, str) or not audience:
        raise InteropCredentialError("a service-specific audience is required")
    if not isinstance(leeway_seconds, int) or not 0 <= leeway_seconds <= 60:
        raise ValueError("leeway_seconds must be between 0 and 60")
    expected_domain = parse_spiffe_id(f"spiffe://{trust_domain}").trust_domain
    if not isinstance(bundle, Mapping) or not isinstance(bundle.get("keys"), list):
        raise InteropCredentialError("SPIFFE trust bundle must contain a keys array")
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    compact_parts = token.split(".")
    if len(compact_parts) != 3:
        raise InteropCredentialError("JWT-SVID must use compact JWS serialization")
    try:
        header = parse_json_strict(_decode_compact_jws_segment(compact_parts[0]))
        unverified_claims = parse_json_strict(_decode_compact_jws_segment(compact_parts[1]))
        _decode_compact_jws_segment(compact_parts[2])
    except (InteropCredentialError, ValueError) as exc:
        raise InteropCredentialError("JWT-SVID header or payload is invalid") from exc
    if not isinstance(header, dict) or not isinstance(unverified_claims, dict):
        raise InteropCredentialError("JWT-SVID header and payload must be JSON objects")
    try:
        import jwt
    except ImportError as exc:
        raise RuntimeError("Install PyJWT[crypto] to validate JWT-SVIDs") from exc
    if set(header) - {"alg", "kid", "typ"}:
        raise InteropCredentialError("JWT-SVID contains an unsupported JOSE header")
    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or algorithm not in _SPIFFE_JWT_ALGORITHMS:
        raise InteropCredentialError("JWT-SVID uses an unsupported signing algorithm")
    token_type = header.get("typ")
    if "typ" in header and (
        not isinstance(token_type, str) or token_type not in {"JWT", "JOSE"}
    ):
        raise InteropCredentialError("JWT-SVID typ must be JWT or JOSE")
    kid = header.get("kid")
    if kid is not None and (not isinstance(kid, str) or not kid):
        raise InteropCredentialError("JWT-SVID kid must be a non-empty string")

    candidates = []
    for jwk in bundle["keys"]:
        if not isinstance(jwk, Mapping) or jwk.get("use") != "jwt-svid":
            continue
        if any(member in jwk for member in ("d", "p", "q", "dp", "dq", "qi", "oth")):
            raise InteropCredentialError("SPIFFE bundle must not expose private JWK material")
        if not isinstance(jwk.get("kid"), str) or not jwk["kid"]:
            continue
        if kid is not None and jwk["kid"] != kid:
            continue
        if jwk.get("alg") is not None and jwk["alg"] != algorithm:
            continue
        key_ops = jwk.get("key_ops")
        if key_ops is not None and (
            not isinstance(key_ops, list) or "verify" not in key_ops
        ):
            continue
        candidates.append(jwk)
    if len(candidates) != 1:
        raise InteropCredentialError("SPIFFE bundle does not identify exactly one JWT-SVID signing key")
    try:
        jwk_key = jwt.PyJWK.from_dict(dict(candidates[0]), algorithm=algorithm)
        claims = jwt.decode(
            token,
            jwk_key.key,
            algorithms=[algorithm],
            audience=audience,
            options={
                "require": ["sub", "aud", "exp"],
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
            },
        )
    except Exception as exc:
        raise InteropCredentialError("JWT-SVID signature, audience, or time validation failed") from exc
    if claims != unverified_claims:
        raise InteropCredentialError("JWT-SVID payload parser disagreement")

    try:
        identity = parse_spiffe_id(claims["sub"])
    except (KeyError, InteropCredentialError) as exc:
        raise InteropCredentialError("JWT-SVID sub claim is not a valid SPIFFE ID") from exc
    if identity.trust_domain != expected_domain:
        raise InteropCredentialError("JWT-SVID subject is outside the configured trust domain")
    raw_audience = claims["aud"]
    if isinstance(raw_audience, str):
        audiences = (raw_audience,)
    elif isinstance(raw_audience, list) and raw_audience and all(
        isinstance(item, str) and item for item in raw_audience
    ):
        audiences = tuple(raw_audience)
    else:
        raise InteropCredentialError("JWT-SVID aud claim must be a non-empty string or array of strings")
    jwt_id = claims.get("jti")
    if jwt_id is not None and (not isinstance(jwt_id, str) or not jwt_id):
        raise InteropCredentialError("JWT-SVID jti claim must be a non-empty string when present")
    expires = claims["exp"]
    if isinstance(expires, bool) or not isinstance(expires, (int, float)):
        raise InteropCredentialError("JWT-SVID exp claim must be a numeric timestamp")
    now_epoch = current.timestamp()
    for claim_name in ("exp", "nbf", "iat"):
        claim_value = claims.get(claim_name)
        if claim_name == "exp" and claim_value is None:
            raise InteropCredentialError("JWT-SVID exp claim is required")
        if claim_value is not None:
            try:
                valid_timestamp = (
                    not isinstance(claim_value, bool)
                    and isinstance(claim_value, (int, float))
                    and math.isfinite(float(claim_value))
                )
            except OverflowError:
                valid_timestamp = False
            if not valid_timestamp:
                raise InteropCredentialError(
                    f"JWT-SVID {claim_name} claim must be a finite numeric timestamp"
                )
    if claims["exp"] <= now_epoch - leeway_seconds:
        raise InteropCredentialError("JWT-SVID is expired")
    if claims.get("nbf") is not None and claims["nbf"] > now_epoch + leeway_seconds:
        raise InteropCredentialError("JWT-SVID is not yet valid")
    if claims.get("iat") is not None and claims["iat"] > now_epoch + leeway_seconds:
        raise InteropCredentialError("JWT-SVID iat is in the future")
    try:
        expires_at = datetime.fromtimestamp(expires, UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise InteropCredentialError("JWT-SVID exp timestamp is outside the supported range") from exc
    fields = {"RSA": ("kty", "n", "e"), "EC": ("kty", "crv", "x", "y")}[candidates[0]["kty"]]
    public_key_hash = hashlib.sha256(canonicalize_json({k: candidates[0][k] for k in fields})).digest()
    issuer_digest = hashlib.sha256(base64.urlsafe_b64encode(public_key_hash).rstrip(b"=")).hexdigest()
    return VerifiedSpiffeJwtSvid(
        spiffe_id=identity,
        audience=audiences,
        expires_at=expires_at,
        key_id=kid,
        algorithm=algorithm,
        jwt_id=jwt_id,
        claims=claims,
        issuer_digest=issuer_digest,
    )


def _oauth_actor(value: Any, *, label: str) -> OAuth8693Actor:
    if not isinstance(value, Mapping):
        raise InteropCredentialError(f"OAuth {label} claim must be an object")
    subject = value.get("sub")
    issuer = value.get("iss")
    if not isinstance(subject, str) or not subject:
        raise InteropCredentialError(f"OAuth {label} claim requires a non-empty sub")
    if issuer is not None and (not isinstance(issuer, str) or not issuer):
        raise InteropCredentialError(f"OAuth {label} iss claim must be a non-empty string")
    identity_claims = {
        key: item for key, item in value.items()
        if key not in {"exp", "nbf", "aud"}
    }
    return OAuth8693Actor(subject=subject, issuer=issuer, identity_claims=identity_claims)


def extract_oauth8693_context(verified_claims: Mapping[str, Any]) -> OAuth8693Context:
    """Extract RFC 8693 subject/actor context from already-verified JWT claims.

    This function does not validate a JWT, issuer, signature, expiry, audience,
    or authorization policy. Nested prior actors are audit history only; only
    the current outermost actor is the current actor for access-control context.
    """
    if not isinstance(verified_claims, Mapping):
        raise TypeError("verified_claims must be a mapping")
    subject = _oauth_actor(
        {"sub": verified_claims.get("sub"), "iss": verified_claims.get("iss")},
        label="subject",
    )
    current = None
    prior: list[OAuth8693Actor] = []
    node = verified_claims.get("act")
    depth = 0
    while node is not None:
        depth += 1
        if depth > 16:
            raise InteropCredentialError("OAuth act chain exceeds the 16-hop parser limit")
        actor = _oauth_actor(node, label="act")
        if current is None:
            current = actor
        else:
            prior.append(actor)
        node = node.get("act")
    authorized = None
    if verified_claims.get("may_act") is not None:
        authorized = _oauth_actor(verified_claims["may_act"], label="may_act")
    raw_aud = verified_claims.get("aud", ())
    if isinstance(raw_aud, str):
        audiences = (raw_aud,)
    elif isinstance(raw_aud, list) and all(isinstance(item, str) for item in raw_aud):
        audiences = tuple(raw_aud)
    elif raw_aud == ():
        audiences = ()
    else:
        raise InteropCredentialError("OAuth aud claim must be a string or array of strings")
    raw_scope = verified_claims.get("scope", "")
    if not isinstance(raw_scope, str):
        raise InteropCredentialError("OAuth scope claim must be a space-delimited string")
    scopes = tuple(raw_scope.split())
    return OAuth8693Context(
        subject=subject,
        current_actor=current,
        prior_actors=tuple(prior),
        authorized_actor=authorized,
        audience=audiences,
        scopes=scopes,
    )

