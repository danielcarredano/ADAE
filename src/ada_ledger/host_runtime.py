from __future__ import annotations

import asyncio
import os
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, Self
from urllib.parse import parse_qs, urlsplit

from .canonical_json import parse_json_strict
from .enterprise_authorization import PostgresMcpAuthorizationBackend
from .execution import (
    CloudOperationReferenceExecutor,
    ExecutionGateway,
    PaymentReferenceExecutor,
)
from .interop import (
    VerifiedSpiffeJwtSvid,
    VerifiedSpiffeJwtSvidProvider,
    parse_spiffe_id,
    verify_jwt_svid,
)
from .mcp_server import create_adae_mcp_server
from .oidc import OidcJwksTokenVerifier
from .postgres import PostgresLedger


class HostIntegrationError(RuntimeError):
    """Production host configuration or identity integration is not ready."""


class SpiffeJwtSvidMaterialSource(Protocol):
    async def fetch(self, *, audience: str) -> tuple[str, Mapping[str, Any]]:
        """Return a current SVID JWT and its authenticated trust bundle."""
        ...


class RefreshingSpiffeJwtSvidProvider:
    """Fetch and cryptographically verify a new SVID for each protected operation."""

    def __init__(
        self,
        *,
        source: SpiffeJwtSvidMaterialSource,
        trust_domain: str,
        expected_spiffe_id: str,
        audience: str,
        clock_skew_seconds: int = 5,
    ) -> None:
        identity = parse_spiffe_id(expected_spiffe_id)
        if identity.trust_domain != trust_domain or not identity.path:
            raise ValueError("expected SPIFFE service ID must belong to the configured trust domain and include a path")
        if not isinstance(audience, str) or not audience:
            raise ValueError("an exact workload audience is required")
        if not 0 <= clock_skew_seconds <= 30:
            raise ValueError("clock_skew_seconds must be between 0 and 30")
        self.source = source
        self.trust_domain = trust_domain
        self.expected_spiffe_id = identity.value
        self.audience = audience
        self.clock_skew_seconds = clock_skew_seconds

    async def get_verified_svid(self) -> VerifiedSpiffeJwtSvid:
        token, bundle = await self.source.fetch(audience=self.audience)
        verified = verify_jwt_svid(
            token,
            trust_domain=self.trust_domain,
            bundle=bundle,
            audience=self.audience,
            leeway_seconds=self.clock_skew_seconds,
        )
        if verified.spiffe_id.value != self.expected_spiffe_id:
            raise HostIntegrationError("SPIFFE JWT-SVID subject does not match the configured ADAE workload")
        if verified.audience != (self.audience,):
            raise HostIntegrationError("SPIFFE JWT-SVID must have exactly the configured audience")
        return verified


class FileSpiffeJwtSvidSource:
    """Read a SPIRE sidecar's projected token and bundle without following symlinks."""

    def __init__(self, *, token_path: str | Path, bundle_path: str | Path) -> None:
        self.token_path = Path(token_path)
        self.bundle_path = Path(bundle_path)

    @staticmethod
    def _read_regular_file(path: Path, *, maximum_bytes: int, secret: bool, immutable: bool = False) -> bytes:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_size < 1 or info.st_size > maximum_bytes:
                raise HostIntegrationError(f"projected identity file {path.name} has an invalid type or size")
            if secret and info.st_mode & 0o077:
                raise HostIntegrationError("projected JWT-SVID token file must not be group/world accessible")
            if immutable and info.st_mode & 0o022:
                raise HostIntegrationError("projected SPIFFE trust bundle must not be group/world writable")
            chunks: list[bytes] = []
            remaining = maximum_bytes + 1
            while remaining:
                chunk = os.read(descriptor, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            if len(data) > maximum_bytes:
                raise HostIntegrationError("projected identity file exceeds its size limit")
            return data
        finally:
            os.close(descriptor)

    async def fetch(self, *, audience: str) -> tuple[str, Mapping[str, Any]]:
        del audience  # Audience is validated against the signed JWT-SVID by the verifier.
        def read() -> tuple[str, Mapping[str, Any]]:
            token = self._read_regular_file(self.token_path, maximum_bytes=16 * 1024, secret=True).decode("ascii").strip()
            if not token:
                raise HostIntegrationError("projected JWT-SVID token is empty")
            raw_bundle = self._read_regular_file(self.bundle_path, maximum_bytes=256 * 1024, secret=False, immutable=True)
            bundle = parse_json_strict(raw_bundle)
            if not isinstance(bundle, Mapping) or not isinstance(bundle.get("keys"), list):
                raise HostIntegrationError("projected SPIFFE bundle must contain a keys array")
            return token, bundle
        return await asyncio.to_thread(read)


@dataclass(frozen=True, slots=True)
class ProductionHostConfig:
    database_url: str = field(repr=False)
    oidc_issuer_url: str
    oidc_jwks_url: str
    resource_server_url: str
    authorization_server_url: str
    executor_trust_domain: str
    executor_spiffe_id: str
    executor_svid_audience: str
    tenant_claim: str = "tenant_id"
    client_id_claim: str = "client_id"
    scope_claim: str = "scope"
    oidc_algorithms: tuple[str, ...] = ("RS256", "ES256")
    db_pool_min: int = 2
    db_pool_max: int = 20
    max_revocation_cache_age_seconds: int = 5
    require_database_tls: bool = True
    allow_insecure_localhost: bool = False

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ProductionHostConfig:
        env = os.environ if environ is None else environ
        required = (
            "ADAE_DATABASE_URL", "ADAE_OIDC_ISSUER_URL", "ADAE_OIDC_JWKS_URL",
            "ADAE_RESOURCE_SERVER_URL", "ADAE_EXECUTOR_TRUST_DOMAIN",
            "ADAE_EXECUTOR_SPIFFE_ID", "ADAE_EXECUTOR_SVID_AUDIENCE",
        )
        missing = [name for name in required if not env.get(name)]
        if missing:
            raise HostIntegrationError("missing required host settings: " + ", ".join(missing))

        def boolean(name: str, default: bool) -> bool:
            value = env.get(name)
            if value is None:
                return default
            if value.lower() in {"1", "true", "yes"}:
                return True
            if value.lower() in {"0", "false", "no"}:
                return False
            raise HostIntegrationError(f"{name} must be true or false")

        def integer(name: str, default: int) -> int:
            try:
                return int(env.get(name, str(default)))
            except ValueError as exc:
                raise HostIntegrationError(f"{name} must be an integer") from exc

        cfg = cls(
            database_url=env["ADAE_DATABASE_URL"],
            oidc_issuer_url=env["ADAE_OIDC_ISSUER_URL"],
            oidc_jwks_url=env["ADAE_OIDC_JWKS_URL"],
            resource_server_url=env["ADAE_RESOURCE_SERVER_URL"],
            authorization_server_url=env.get("ADAE_AUTHORIZATION_SERVER_URL", env["ADAE_OIDC_ISSUER_URL"]),
            executor_trust_domain=env["ADAE_EXECUTOR_TRUST_DOMAIN"],
            executor_spiffe_id=env["ADAE_EXECUTOR_SPIFFE_ID"],
            executor_svid_audience=env["ADAE_EXECUTOR_SVID_AUDIENCE"],
            tenant_claim=env.get("ADAE_TENANT_CLAIM", "tenant_id"),
            client_id_claim=env.get("ADAE_CLIENT_ID_CLAIM", "client_id"),
            scope_claim=env.get("ADAE_SCOPE_CLAIM", "scope"),
            oidc_algorithms=tuple(item.strip() for item in env.get("ADAE_OIDC_ALGORITHMS", "RS256,ES256").split(",") if item.strip()),
            db_pool_min=integer("ADAE_DB_POOL_MIN", 2),
            db_pool_max=integer("ADAE_DB_POOL_MAX", 20),
            max_revocation_cache_age_seconds=integer("ADAE_REVOCATION_MAX_CACHE_AGE_SECONDS", 5),
            require_database_tls=boolean("ADAE_REQUIRE_DATABASE_TLS", True),
            allow_insecure_localhost=boolean("ADAE_ALLOW_INSECURE_LOCALHOST", False),
        )
        cfg.validate()
        return cfg

    def validate(self) -> None:
        database = urlsplit(self.database_url)
        if database.scheme not in {"postgres", "postgresql"} or not database.hostname or not database.username:
            raise HostIntegrationError("ADAE_DATABASE_URL must be an absolute PostgreSQL URL with a database username")
        query = parse_qs(database.query)
        ssl_modes = query.get("sslmode", [])
        if len(ssl_modes) > 1:
            raise HostIntegrationError("ADAE_DATABASE_URL must not contain duplicate sslmode settings")
        sslmode = ssl_modes[0] if ssl_modes else None
        local_hosts = {"localhost", "127.0.0.1", "::1"}
        local_database = database.hostname in local_hosts
        explicit_local_insecure = self.allow_insecure_localhost and local_database and not self.require_database_tls
        if self.require_database_tls and sslmode != "verify-full":
            raise HostIntegrationError("ADAE_DATABASE_URL must set sslmode=verify-full")
        if sslmode != "verify-full" and not explicit_local_insecure:
            raise HostIntegrationError("database TLS mode must be verify-full; plaintext is localhost-test-only")
        if not 1 <= self.db_pool_min <= self.db_pool_max <= 100:
            raise HostIntegrationError("database pool bounds must satisfy 1 <= min <= max <= 100")
        if not 0 <= self.max_revocation_cache_age_seconds <= 30:
            raise HostIntegrationError("revocation cache age must be between 0 and 30 seconds")
        for label, value in (
            ("OIDC issuer", self.oidc_issuer_url),
            ("OIDC JWKS", self.oidc_jwks_url),
            ("MCP resource", self.resource_server_url),
            ("OAuth authorization server", self.authorization_server_url),
        ):
            parts = urlsplit(value)
            local_http = (
                self.allow_insecure_localhost
                and parts.scheme == "http"
                and parts.hostname in local_hosts
            )
            if (
                not parts.hostname or parts.username or parts.password or parts.query or parts.fragment
                or (parts.scheme != "https" and not local_http)
            ):
                raise HostIntegrationError(f"{label} must be an absolute HTTPS URL without credentials or query parameters")
        if self.resource_server_url != self.resource_server_url.rstrip("/"):
            raise HostIntegrationError("MCP resource URL must not end with a slash")
        if not self.oidc_algorithms or any(item not in OidcJwksTokenVerifier.SAFE_ALGORITHMS for item in self.oidc_algorithms):
            raise HostIntegrationError("OIDC algorithm list must use supported asymmetric algorithms")
        if not self.tenant_claim or not self.client_id_claim or not self.scope_claim:
            raise HostIntegrationError("OIDC tenant, client and scope claim names are required")
        try:
            identity = parse_spiffe_id(self.executor_spiffe_id)
        except ValueError as exc:
            raise HostIntegrationError("configured executor SPIFFE ID is invalid") from exc
        if identity.trust_domain != self.executor_trust_domain or not identity.path:
            raise HostIntegrationError("executor SPIFFE ID does not match the configured trust domain and service path")
        if not self.executor_svid_audience:
            raise HostIntegrationError("executor SVID audience is required")


@dataclass(slots=True)
class ProductionHostRuntime:
    """Configured MCP ASGI runtime; external process manager owns HTTP serving."""

    ledger: PostgresLedger
    authorization_backend: PostgresMcpAuthorizationBackend
    execution_gateway: ExecutionGateway
    token_verifier: Any
    server: Any
    schema_report: Mapping[str, Any]
    connection_guard_options: Mapping[str, Any] | None = None
    _app: Any = None

    @property
    def app(self):
        """The MCP ASGI app, wrapped in the per-request revocation guard.

        Authorization is never cached per connection: every request (and every
        HTTP/2 stream) re-checks revocation of the connection's transport
        identity, and revoked keep-alive connections are refused and closed.
        """
        if self._app is None:
            app = self.server.streamable_http_app()
            if self.connection_guard_options is not None:
                from .connection_guard import (
                    LedgerRevocationOracle,
                    RevocationConnectionGuard,
                )

                app = RevocationConnectionGuard(
                    app, oracle=LedgerRevocationOracle(self.ledger), **dict(self.connection_guard_options)
                )
            self._app = app
        return self._app

    async def close(self) -> None:
        await self.ledger.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        await self.close()


async def create_production_runtime(
    *,
    config: ProductionHostConfig,
    svid_provider: VerifiedSpiffeJwtSvidProvider,
    adapters: Sequence[Any],
    token_verifier: Any | None = None,
    database_password_provider: Any | None = None,
    ledger_factory: Any = PostgresLedger,
    connection_guard_options: Mapping[str, Any] | None = None,
) -> ProductionHostRuntime:
    """Build the customer-host MCP runtime after verifying every startup dependency.

    This function opens the configured database but never applies migrations,
    creates cloud resources, or installs payment credentials. Customer adapters
    and the SPIFFE material source must be supplied by the deployment host.
    """
    config.validate()
    if not adapters:
        raise HostIntegrationError("at least one customer-approved execution adapter is required")
    if any(isinstance(item, (PaymentReferenceExecutor, CloudOperationReferenceExecutor)) for item in adapters):
        raise HostIntegrationError("local reference simulators cannot be registered as production adapters")
    if not all(
        isinstance(getattr(item, "action_name", None), str)
        and getattr(item, "action_name", None)
        and isinstance(getattr(item, "audiences", None), (set, frozenset))
        and getattr(item, "audiences", None)
        for item in adapters
    ):
        raise HostIntegrationError("each execution adapter must declare an action name and explicit audience allowlist")

    ledger = ledger_factory(
        config.database_url,
        min_size=config.db_pool_min,
        max_size=config.db_pool_max,
        password_provider=database_password_provider,
    )
    opened = False
    try:
        await ledger.open()
        opened = True
        readiness = await ledger.assert_runtime_schema_ready(require_tls=config.require_database_tls)
        initial_svid = await svid_provider.get_verified_svid()
        if not isinstance(initial_svid, VerifiedSpiffeJwtSvid):
            raise HostIntegrationError("SPIFFE source did not produce a cryptographically verified SVID")
        if initial_svid.spiffe_id.value != config.executor_spiffe_id:
            raise HostIntegrationError("initial SVID subject differs from configured executor identity")
        if initial_svid.audience != (config.executor_svid_audience,):
            raise HostIntegrationError("initial SVID audience differs from configured executor audience")

        verifier = token_verifier or OidcJwksTokenVerifier(
            issuer=config.oidc_issuer_url,
            jwks_url=config.oidc_jwks_url,
            audience=config.resource_server_url,
            tenant_claim=config.tenant_claim,
            client_id_claim=config.client_id_claim,
            scope_claim=config.scope_claim,
            algorithms=config.oidc_algorithms,
        )
        backend = PostgresMcpAuthorizationBackend(
            ledger=ledger,
            executor_svid=initial_svid,
            executor_svid_audience=config.executor_svid_audience,
            executor_svid_provider=svid_provider,
            max_revocation_cache_age_seconds=config.max_revocation_cache_age_seconds,
            pop_audience=config.resource_server_url,
        )
        gateway = ExecutionGateway(
            ledger=ledger,
            executor_svid=initial_svid,
            executor_svid_audience=config.executor_svid_audience,
            executor_svid_provider=svid_provider,
            adapters=list(adapters),
        )
        server = create_adae_mcp_server(
            backend=backend,
            token_verifier=verifier,
            issuer_url=config.authorization_server_url,
            resource_server_url=config.resource_server_url,
            allow_insecure_localhost=config.allow_insecure_localhost,
            execution_gateway=gateway,
            version="0.18.0",
        )
        return ProductionHostRuntime(
            ledger=ledger,
            authorization_backend=backend,
            execution_gateway=gateway,
            token_verifier=verifier,
            server=server,
            schema_report=readiness,
            connection_guard_options=(
                {"trust_domain_tenants": {}, "require_identity": True, "require_certificate_bound_token": True}
                if connection_guard_options is None else connection_guard_options
            ),
        )
    except Exception:
        if opened:
            await ledger.close()
        raise
