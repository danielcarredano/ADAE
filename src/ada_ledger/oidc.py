from __future__ import annotations

import asyncio
import math
import ssl
import uuid
from typing import Any
from urllib.parse import urlsplit


class OidcTokenVerificationError(ValueError):
    """A JWT access token does not satisfy the host's fixed OIDC trust policy."""


class OidcJwksTokenVerifier:
    """MCP TokenVerifier for JWT access tokens from one pinned OIDC issuer.

    Discovery is deliberately not performed from token contents. The issuer, JWKS
    URI, algorithm allowlist and resource audience are fixed by host configuration.
    Network-bound key retrieval runs in a worker thread so it cannot block the MCP
    event loop. Invalid credentials return None as required by the MCP SDK.
    """

    SAFE_ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"})

    def __init__(
        self,
        *,
        issuer: str,
        jwks_url: str,
        audience: str,
        tenant_claim: str = "tenant_id",
        client_id_claim: str = "client_id",
        scope_claim: str = "scope",
        algorithms: tuple[str, ...] = ("RS256", "ES256"),
        leeway_seconds: int = 30,
        jwks_cache_seconds: int = 300,
        jwks_timeout_seconds: float = 5.0,
        key_resolver: Any | None = None,
        tenant_resolver: Any | None = None,
        require_certificate_bound: bool = False,
        require_at_jwt_typ: bool = False,
        allow_insecure_localhost: bool = False,
    ) -> None:
        for label, value in (("issuer", issuer), ("JWKS URL", jwks_url), ("audience", audience)):
            parts = urlsplit(value) if isinstance(value, str) else None
            local_http = (
                allow_insecure_localhost is True and parts is not None and parts.scheme == "http"
                and parts.hostname in {"localhost", "127.0.0.1", "::1"}
            )
            if not value or parts is None or (parts.scheme != "https" and not local_http) or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
                raise ValueError(f"{label} must be a fixed absolute HTTPS URL without credentials, query or fragment")
        if not algorithms or len(set(algorithms)) != len(algorithms) or any(item not in self.SAFE_ALGORITHMS for item in algorithms):
            raise ValueError("OIDC algorithms must be a non-empty unique asymmetric allowlist")
        for label, value in (("tenant_claim", tenant_claim), ("client_id_claim", client_id_claim), ("scope_claim", scope_claim)):
            if not isinstance(value, str) or not value or len(value) > 64:
                raise ValueError(f"{label} must be a short non-empty claim name")
        if not 0 <= leeway_seconds <= 60 or not 30 <= jwks_cache_seconds <= 3600 or not 1 <= jwks_timeout_seconds <= 15:
            raise ValueError("OIDC leeway, JWKS cache and timeout are outside safe bounds")
        self.issuer = issuer
        self.jwks_url = jwks_url
        self.audience = audience
        self.tenant_claim = tenant_claim
        self.client_id_claim = client_id_claim
        self.scope_claim = scope_claim
        self.algorithms = algorithms
        self.leeway_seconds = leeway_seconds
        if key_resolver is None:
            try:
                from jwt import PyJWKClient
            except ImportError as exc:  # pragma: no cover - dependency is installed with the MCP extra
                raise RuntimeError("Install PyJWT[crypto] to verify OIDC access tokens") from exc
            key_resolver = PyJWKClient(
                jwks_url,
                cache_jwk_set=True,
                lifespan=jwks_cache_seconds,
                timeout=jwks_timeout_seconds,
                ssl_context=ssl.create_default_context(),
            )
        self._key_resolver = key_resolver
        # M3: when set, (iss, sub, claims) -> tenant UUID from an admin-managed
        # registry; a raw tenant claim, if present, must agree with it.
        self.tenant_resolver = tenant_resolver
        self.require_certificate_bound = require_certificate_bound
        self.require_at_jwt_typ = require_at_jwt_typ

    async def verify_token(self, token: str):
        """Return a verified MCP AccessToken, or None for any invalid credential."""
        if not isinstance(token, str) or not token or len(token) > 16384:
            return None
        try:
            return await asyncio.to_thread(self._verify_sync, token)
        except Exception:  # noqa: BLE001 - the auth boundary must not leak verifier internals
            return None

    def _verify_sync(self, token: str):
        import jwt
        from mcp.server.auth.provider import AccessToken

        header = jwt.get_unverified_header(token)
        if set(header) - {"alg", "kid", "typ"}:
            raise OidcTokenVerificationError("unsupported JOSE header")
        algorithm, key_id = header.get("alg"), header.get("kid")
        if algorithm not in self.algorithms or not isinstance(key_id, str) or not key_id:
            raise OidcTokenVerificationError("algorithm or key ID is not trusted")
        allowed_typ = ("at+jwt", "application/at+jwt") if self.require_at_jwt_typ else (None, "JWT", "at+jwt", "application/at+jwt")
        if header.get("typ") not in allowed_typ:
            raise OidcTokenVerificationError("unexpected access-token type")
        signing_key = self._key_resolver.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=[algorithm],
            issuer=self.issuer,
            audience=self.audience,
            leeway=self.leeway_seconds,
            options={"require": ["iss", "sub", "aud", "exp", "iat"]},
        )
        subject = claims.get("sub")
        tenant = claims.get(self.tenant_claim)
        client_id = claims.get(self.client_id_claim)
        if not isinstance(subject, str) or not subject or len(subject) > 256 or any(ord(ch) < 0x20 for ch in subject):
            raise OidcTokenVerificationError("subject claim is invalid")
        if self.tenant_resolver is not None:
            resolved = self.tenant_resolver(claims.get("iss"), subject, claims)
            if not isinstance(resolved, str) or not resolved:
                raise OidcTokenVerificationError("principal is not mapped to a tenant")
            if tenant is not None and tenant != resolved:
                raise OidcTokenVerificationError("tenant claim conflicts with the registered tenant mapping")
            tenant = resolved
        if not isinstance(tenant, str) or len(tenant) > 64:
            raise OidcTokenVerificationError("tenant claim is missing or invalid")
        cnf = claims.get("cnf")
        if self.require_certificate_bound and not (
            isinstance(cnf, dict) and isinstance(cnf.get("x5t#S256"), str) and len(cnf["x5t#S256"]) == 43
        ):
            raise OidcTokenVerificationError("access token must be certificate-bound (RFC 8705 cnf.x5t#S256)")
        try:
            tenant_id = str(uuid.UUID(tenant))
        except (ValueError, AttributeError) as exc:
            raise OidcTokenVerificationError("tenant claim must be a UUID") from exc
        if not isinstance(client_id, str) or not client_id or len(client_id) > 256:
            raise OidcTokenVerificationError("client ID claim is missing or invalid")
        authorized_party = claims.get("azp")
        if authorized_party is not None and authorized_party != client_id:
            raise OidcTokenVerificationError("authorized-party and client ID claims differ")
        raw_audience = claims.get("aud")
        audiences = [raw_audience] if isinstance(raw_audience, str) else raw_audience
        if not isinstance(audiences, list) or self.audience not in audiences:
            raise OidcTokenVerificationError("resource audience is invalid")
        if len(audiences) > 1 and authorized_party != client_id:
            raise OidcTokenVerificationError("multi-audience tokens require a matching azp claim")
        resource_claim = claims.get("resource")
        if resource_claim is not None and resource_claim != self.audience:
            raise OidcTokenVerificationError("resource claim is not this MCP resource")
        expiration = claims.get("exp")
        issued_at = claims.get("iat")
        if any(isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) for value in (expiration, issued_at)):
            raise OidcTokenVerificationError("token time claims must be finite numeric timestamps")
        raw_scopes = claims.get(self.scope_claim)
        if raw_scopes is None and self.scope_claim == "scope":
            raw_scopes = claims.get("scp")
        if isinstance(raw_scopes, str):
            scopes = raw_scopes.split()
        elif isinstance(raw_scopes, list) and all(isinstance(item, str) and item for item in raw_scopes):
            scopes = raw_scopes
        else:
            raise OidcTokenVerificationError("scope claim must be a space-delimited string or string array")
        if len(scopes) != len(set(scopes)) or any(len(item) > 128 for item in scopes):
            raise OidcTokenVerificationError("scope claim contains duplicates or oversized values")
        return AccessToken(
            token=token,
            client_id=client_id,
            scopes=scopes,
            expires_at=int(expiration),
            resource=self.audience,
            subject=subject,
            claims={**claims, self.tenant_claim: tenant_id},
        )
