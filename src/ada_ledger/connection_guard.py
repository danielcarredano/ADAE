"""Per-request, fail-closed revocation enforcement for long-lived connections.

HTTP/1.1 keep-alive and HTTP/2 multiplex many requests over one TLS
connection. A gateway that authorizes the *connection* once and then caches
the decision keeps serving a peer after its key, workload identity or
delegation is revoked. This ASGI middleware never caches authorization per
connection:

* every request (every HTTP/2 stream) re-resolves the transport identity bound
  to the connection (mTLS peer certificate: SPIFFE ID + ``x5t#S256``) and asks
  the :class:`RevocationOracle` whether any of its subjects is revoked;
* an optional ``ADAE-Revocation-Epoch: <epoch>; observed=<unix>`` header (or a
  mandatory one when ``require_epoch_header``) is compared with the durable
  revocation head; a gap or an observation older than ``max_epoch_staleness``
  (default 5 s) is rejected;
* once a connection is found revoked it is remembered as dead: every later
  request on it is refused without another lookup and the response carries
  ``Connection: close`` on HTTP/1.x; the ``adae.close_connection`` ASGI extension can drop
  the socket. Sticky denial and push notifications require server-owned
  ``adae.connection_state`` shared across requests on one socket;
* :meth:`RevocationConnectionGuard.on_revocation` lets the revocation outbox
  consumer push revoked subject digests so matching live connections are torn
  down immediately, before their next request.

The middleware is defence in depth: the database acceptance and execution
RPCs re-check revocation under the tenant lock regardless.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol
from uuid import uuid4
from weakref import WeakValueDictionary

from .interop import parse_spiffe_id
from .revocation_subjects import certificate_subject_digest, principal_subject_digest

logger = logging.getLogger(__name__)

_EPOCH_HEADER = b"adae-revocation-epoch"
_EPOCH_RE = re.compile(r"^\s*(\d{1,18})\s*;\s*observed=(\d{1,12})\s*$")


@dataclass(frozen=True, slots=True)
class TransportIdentity:
    """Identity proven by the transport for one connection."""

    connection_id: str
    spiffe_id: str
    cert_thumbprint: str | None = None  # RFC 8705 x5t#S256 (base64url SHA-256 of DER)
    tenant_id: str | None = None

    @property
    def trust_domain(self) -> str:
        return parse_spiffe_id(self.spiffe_id).trust_domain

    def subject_digests(self) -> list[str]:
        subjects = {principal_subject_digest(self.spiffe_id)}
        if self.cert_thumbprint:
            subjects.add(certificate_subject_digest(self.cert_thumbprint))
        return sorted(subjects)


class RevocationOracle(Protocol):
    async def revoked_subjects(self, *, tenant_id: str, subject_digests: list[str]) -> set[str]: ...

    async def current_epoch(self, *, tenant_id: str) -> int: ...


class LedgerRevocationOracle:
    """Oracle backed by the durable ledger; one query per request, no cache."""

    def __init__(self, ledger: Any) -> None:
        self.ledger = ledger

    async def revoked_subjects(self, *, tenant_id: str, subject_digests: list[str]) -> set[str]:
        return await self.ledger.get_effective_revoked_subjects(tenant_id=tenant_id, subject_digests=subject_digests)

    async def current_epoch(self, *, tenant_id: str) -> int:
        return (await self.ledger.get_revocation_epoch(tenant_id=tenant_id)).epoch


def certificate_thumbprint(der: bytes) -> str:
    """RFC 8705 ``x5t#S256``: base64url(SHA-256(DER certificate))."""
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=").decode("ascii")


def spiffe_id_from_certificate(der: bytes) -> str:
    """Return the single SPIFFE URI SAN of an X.509-SVID leaf certificate."""
    from cryptography import x509

    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("certificate has no subjectAltName") from exc
    uris = [value for value in san.get_values_for_type(x509.UniformResourceIdentifier) if value.startswith("spiffe://")]
    if len(uris) != 1:
        raise ValueError("X.509-SVID must carry exactly one SPIFFE URI SAN")
    return parse_spiffe_id(uris[0]).value


def connection_key(scope: Mapping[str, Any]) -> str:
    client = scope.get("client") or ("", 0)
    server = scope.get("server") or ("", 0)
    return f"{client[0]}:{client[1]}->{server[0]}:{server[1]}"


def asgi_tls_peer_identity(scope: Mapping[str, Any]) -> TransportIdentity | None:
    """Read the mTLS peer from the ASGI TLS extension (``client_cert_chain`` PEM list)."""
    tls = (scope.get("extensions") or {}).get("tls")
    if not isinstance(tls, Mapping):
        return None
    chain = tls.get("client_cert_chain")
    if not chain:
        return None
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    leaf = chain[0]
    der = x509.load_pem_x509_certificate(leaf.encode() if isinstance(leaf, str) else leaf).public_bytes(Encoding.DER)
    return TransportIdentity(connection_key(scope), spiffe_id_from_certificate(der), certificate_thumbprint(der))


class ConnectionState:
    """Create one per live socket and share it across its ASGI request scopes."""

    def __init__(self) -> None:
        self.id = uuid4().hex
        self.subjects: set[str] = set()
        self.revoked = False
        self.closer: Callable[[], Any] | None = None

    async def close(self) -> None:
        closer, self.closer = self.closer, None
        if closer is not None:
            try:
                result = closer()
                if inspect.isawaitable(result):
                    await result
            except Exception:  # a broken adapter must not interrupt other socket closures
                logger.exception("Revoked connection close callback failed")


def with_anycorn_connection_state(app: Any) -> Any:
    """Anycorn 0.20.1 shares the same TLS metadata dict across a TCP connection."""

    async def wrapped(scope, receive, send):
        if scope.get("type") == "http":
            extensions = scope.get("extensions") or {}
            tls = extensions.get("tls")
            if isinstance(tls, dict):
                state = tls.get("_adae_connection_state")
                if state is None:
                    state = tls["_adae_connection_state"] = ConnectionState()
                scope = {**scope, "extensions": {**extensions, "adae.connection_state": state}}
        return await app(scope, receive, send)

    return wrapped


@dataclass
class ConnectionRegistry:
    """Index live connections without owning their lifetime."""

    connections: WeakValueDictionary[str, ConnectionState] = field(default_factory=WeakValueDictionary)

    def bind(self, state: ConnectionState, subjects: Iterable[str]) -> None:
        state.subjects.update(subjects)
        self.connections[state.id] = state

    async def on_revocation(self, digests: Iterable[str]) -> list[str]:
        revoked = set(digests)
        victims = [state for state in self.connections.values() if state.subjects & revoked and not state.revoked]
        for state in victims:
            state.revoked = True
        for state in victims:
            await state.close()
        return [state.id for state in victims]


IdentityResolver = Callable[[Mapping[str, Any]], "TransportIdentity | None | Awaitable[TransportIdentity | None]"]


class RevocationConnectionGuard:
    """ASGI middleware that re-checks revocation on every request of a connection."""

    def __init__(
        self,
        app: Any,
        *,
        oracle: RevocationOracle,
        identity_resolver: IdentityResolver = asgi_tls_peer_identity,
        trust_domain_tenants: Mapping[str, str] | None = None,
        require_identity: bool = True,
        require_epoch_header: bool = False,
        max_epoch_staleness_seconds: int = 5,
        require_certificate_bound_token: bool = False,
        registry: ConnectionRegistry | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not 0 <= max_epoch_staleness_seconds <= 60:
            raise ValueError("max_epoch_staleness_seconds must be between 0 and 60")
        self.app = app
        self.oracle = oracle
        self.identity_resolver = identity_resolver
        self.trust_domain_tenants = dict(trust_domain_tenants or {})
        self.require_identity = require_identity
        self.require_epoch_header = require_epoch_header
        self.max_epoch_staleness_seconds = max_epoch_staleness_seconds
        self.require_certificate_bound_token = require_certificate_bound_token
        self.registry = registry or ConnectionRegistry()
        self.clock = clock
        self.checks = 0

    async def on_revocation(self, digests: Iterable[str]) -> list[str]:
        return await self.registry.on_revocation(digests)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        extensions = scope.get("extensions") or {}
        state = extensions.get("adae.connection_state")
        tracked = isinstance(state, ConnectionState)
        if not tracked:
            state = ConnectionState()
        if state.revoked:
            return await self._deny(scope, send, 403, "connection_revoked")
        try:
            resolved = self.identity_resolver(scope)
            identity = await resolved if asyncio.iscoroutine(resolved) else resolved
        except Exception:  # noqa: BLE001 - an unparseable peer is unauthenticated
            identity = None
        if identity is None:
            if self.require_identity:
                return await self._deny(scope, send, 401, "transport_identity_required", close=True)
            return await self.app(scope, receive, send)
        tenant_id = identity.tenant_id or self.trust_domain_tenants.get(identity.trust_domain)
        if not tenant_id:
            return await self._deny(scope, send, 403, "trust_domain_not_registered", close=True)
        subjects = identity.subject_digests()
        if tracked:
            self.registry.bind(state, subjects)
        closer = extensions.get("adae.close_connection")
        if callable(closer) and state.closer is None and not state.revoked:
            state.closer = closer
        try:
            self.checks += 1
            revoked = await self.oracle.revoked_subjects(tenant_id=tenant_id, subject_digests=subjects)
            current_epoch = await self.oracle.current_epoch(tenant_id=tenant_id)
        except Exception:  # noqa: BLE001 - revocation backend failure fails closed
            return await self._deny(scope, send, 503, "revocation_state_unavailable")
        if revoked or state.revoked:
            # Mark the connection dead before the awaited response write so a
            # concurrent HTTP/2 stream cannot pass the guard. Send the denial
            # before invoking the transport closer: closing first can discard
            # the 403 before it reaches the peer.
            state.revoked = True
            try:
                await self._deny(scope, send, 403, "connection_revoked", close=True)
            finally:
                await state.close()
            return
        binding_error = self._check_token_binding(scope, identity, tenant_id)
        if binding_error:
            return await self._deny(scope, send, 401, binding_error, close=True)
        epoch_error = self._check_epoch_header(scope, current_epoch)
        if epoch_error:
            return await self._deny(scope, send, 409, epoch_error, extra={"current_epoch": current_epoch})
        return await self.app(scope, receive, send)

    def _check_token_binding(self, scope, identity: TransportIdentity, tenant_id: str) -> str | None:
        """RFC 8705: a bearer JWT must be bound to this connection's certificate.

        Only the binding is checked here; the token's signature, issuer and
        audience are verified by the MCP auth middleware behind this guard, so a
        forged ``cnf`` cannot pass both layers. The token tenant (if any) must be
        the tenant registered for the peer's SPIFFE trust domain (M3).
        """
        values = [value for name, value in scope.get("headers") or [] if name.lower() == b"authorization"]
        if not values:
            return "bound_access_token_required" if self.require_certificate_bound_token else None
        if len(values) != 1:
            return "ambiguous_authorization_header"
        scheme, _, token = values[0].decode("latin-1").partition(" ")
        if scheme.lower() != "bearer" or token.count(".") != 2:
            return "bound_access_token_required" if self.require_certificate_bound_token else None
        try:
            segment = token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
        except (ValueError, json.JSONDecodeError):
            return "access_token_malformed"
        if not isinstance(claims, dict):
            return "access_token_malformed"
        cnf = claims.get("cnf")
        bound = cnf.get("x5t#S256") if isinstance(cnf, dict) else None
        if (bound is not None or self.require_certificate_bound_token) and (
            not identity.cert_thumbprint or bound != identity.cert_thumbprint
        ):
            return "access_token_not_bound_to_certificate"
        claimed_tenant = claims.get("tenant_id")
        if claimed_tenant is not None and claimed_tenant != tenant_id:
            return "token_tenant_conflicts_with_trust_domain"
        return None

    def _check_epoch_header(self, scope, current_epoch: int) -> str | None:
        values = [value for name, value in scope.get("headers") or [] if name.lower() == _EPOCH_HEADER]
        if not values:
            return "revocation_epoch_required" if self.require_epoch_header else None
        if len(values) != 1:
            return "revocation_epoch_invalid"
        match = _EPOCH_RE.match(values[0].decode("latin-1"))
        if not match:
            return "revocation_epoch_invalid"
        epoch, observed = int(match.group(1)), int(match.group(2))
        now = int(self.clock())
        if epoch != current_epoch:
            return "revocation_epoch_gap"
        if observed > now + 2 or now - observed > self.max_epoch_staleness_seconds:
            return "revocation_epoch_stale"
        return None

    @staticmethod
    async def _deny(scope, send, status: int, reason: str, *, close: bool = True, extra: Mapping[str, Any] | None = None):
        body = json.dumps({"allowed": False, "fail_closed": True, "reason": reason, **(extra or {})}).encode()
        headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
        if close and scope.get("http_version", "1.1") in {"1.0", "1.1"}:
            headers.append((b"connection", b"close"))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})


__all__ = [
    "ConnectionRegistry",
    "ConnectionState",
    "LedgerRevocationOracle",
    "RevocationConnectionGuard",
    "RevocationOracle",
    "TransportIdentity",
    "asgi_tls_peer_identity",
    "certificate_thumbprint",
    "connection_key",
    "spiffe_id_from_certificate",
    "with_anycorn_connection_state",
]
