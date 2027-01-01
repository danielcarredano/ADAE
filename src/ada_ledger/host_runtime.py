from __future__ import annotations

import asyncio
import os
import stat
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _distribution_version
from pathlib import Path
from typing import Any, Protocol, Self
from urllib.parse import parse_qs, urlsplit

from .attestation import HostAttestation
from .binding import CrossLayerBindingVerifier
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
from .request_path import normalize_tenant_count_scopes
from .spiffe_workload_api import SpiffeWorkloadApiClient
from .spiffe_x509_workload_api import SpiffeX509WorkloadApiClient


class HostIntegrationError(RuntimeError):
    """Production host configuration or identity integration is not ready."""


PACKAGE_DISTRIBUTION = "agent-delegation-attestation-ledger"


def package_version() -> str:
    """Return the installed ADAE package version reported to MCP clients."""
    try:
        return _distribution_version(PACKAGE_DISTRIBUTION)
    except PackageNotFoundError:
        return "0+unknown"


def _load_private_runtime_json(path_value: str, *, label: str, maximum_bytes: int = 1024 * 1024) -> Mapping[str, Any]:
    path = Path(path_value)
    if not path.is_absolute():
        raise HostIntegrationError(f"{label} path must be absolute")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= maximum_bytes:
            raise HostIntegrationError(f"{label} file has an invalid type or size")
        if info.st_mode & 0o077:
            raise HostIntegrationError(f"{label} file must not be group/world accessible")
        chunks: list[bytes] = []
        remaining = maximum_bytes + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        content = b"".join(chunks)
        if len(content) > maximum_bytes:
            raise HostIntegrationError(f"{label} file exceeds its size limit")
    finally:
        os.close(descriptor)
    decoded = parse_json_strict(content)
    if not isinstance(decoded, Mapping):
        raise HostIntegrationError(f"{label} file must contain a JSON object")
    return decoded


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
    spire_workload_api_socket: str | None = None
    transport_x509_svid_id: str | None = None
    transport_trust_domain: str | None = None
    transport_svid_audience: str | None = None
    cross_layer_root_keys_file: str | None = field(default=None, repr=False)
    cross_layer_policy_file: str | None = field(default=None, repr=False)
    require_cross_layer_binding: bool = False
    tenant_claim: str = "tenant_id"
    client_id_claim: str = "client_id"
    scope_claim: str = "scope"
    oidc_algorithms: tuple[str, ...] = ("RS256", "ES256")
    db_pool_min: int = 2
    db_pool_max: int = 20
    max_revocation_cache_age_seconds: int = 5
    require_database_tls: bool = True
    allow_insecure_localhost: bool = False
    # Appended to preserve the original positional constructor contract.
    # New callers should pass this server-controlled option by keyword.
    require_argument_constraints: bool = False
    tenant_count_scopes: Mapping[str, Collection[str]] | None = field(default=None, repr=False, hash=False)

    def __post_init__(self) -> None:
        try:
            scopes = normalize_tenant_count_scopes(self.tenant_count_scopes)
        except (TypeError, ValueError) as exc:
            raise HostIntegrationError("invalid ADAE_TENANT_COUNT_SCOPES ownership map") from exc
        object.__setattr__(self, "tenant_count_scopes", scopes)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ProductionHostConfig:
        env = os.environ if environ is None else environ
        if env.get("SUPABASE_DB_URL"):
            from .supabase import SupabasePostgresConfig

            SupabasePostgresConfig.from_env(env)
        required = (
            "ADAE_OIDC_ISSUER_URL", "ADAE_OIDC_JWKS_URL",
            "ADAE_RESOURCE_SERVER_URL", "ADAE_EXECUTOR_TRUST_DOMAIN",
            "ADAE_EXECUTOR_SPIFFE_ID", "ADAE_EXECUTOR_SVID_AUDIENCE",
        )
        missing = [name for name in required if not env.get(name)]
        if not (env.get("SUPABASE_DB_URL") or env.get("ADAE_DATABASE_URL")):
            missing.insert(0, "SUPABASE_DB_URL (or ADAE_DATABASE_URL)")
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

        scopes = None
        if "ADAE_TENANT_COUNT_SCOPES" in env:
            try:
                scopes = parse_json_strict(env["ADAE_TENANT_COUNT_SCOPES"])
            except (TypeError, ValueError) as exc:
                raise HostIntegrationError("invalid ADAE_TENANT_COUNT_SCOPES JSON") from exc
            if not isinstance(scopes, Mapping):
                raise HostIntegrationError("ADAE_TENANT_COUNT_SCOPES must be an object")
        cfg = cls(
            tenant_count_scopes=scopes,
            database_url=env.get("SUPABASE_DB_URL") or env["ADAE_DATABASE_URL"],
            oidc_issuer_url=env["ADAE_OIDC_ISSUER_URL"],
            oidc_jwks_url=env["ADAE_OIDC_JWKS_URL"],
            resource_server_url=env["ADAE_RESOURCE_SERVER_URL"],
            authorization_server_url=env.get("ADAE_AUTHORIZATION_SERVER_URL", env["ADAE_OIDC_ISSUER_URL"]),
            executor_trust_domain=env["ADAE_EXECUTOR_TRUST_DOMAIN"],
            executor_spiffe_id=env["ADAE_EXECUTOR_SPIFFE_ID"],
            executor_svid_audience=env["ADAE_EXECUTOR_SVID_AUDIENCE"],
            spire_workload_api_socket=env.get("ADAE_SPIFFE_WORKLOAD_API_SOCKET"),
            transport_x509_svid_id=env.get("ADAE_SPIFFE_X509_SVID_ID"),
            transport_trust_domain=env.get("ADAE_TRANSPORT_TRUST_DOMAIN"),
            transport_svid_audience=env.get("ADAE_TRANSPORT_SVID_AUDIENCE"),
            cross_layer_root_keys_file=env.get("ADAE_CROSS_LAYER_ROOT_KEYS_FILE"),
            cross_layer_policy_file=env.get("ADAE_CROSS_LAYER_POLICY_FILE"),
            require_cross_layer_binding=boolean("ADAE_REQUIRE_CROSS_LAYER_BINDING", False),
            require_argument_constraints=boolean("ADAE_REQUIRE_ARGUMENT_CONSTRAINTS", False),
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
        if not isinstance(self.require_cross_layer_binding, bool):
            raise HostIntegrationError("require_cross_layer_binding must be boolean")
        if not isinstance(self.require_argument_constraints, bool):
            raise HostIntegrationError("require_argument_constraints must be boolean")
        if self.transport_x509_svid_id is not None:
            if not self.spire_workload_api_socket:
                raise HostIntegrationError("ADAE_SPIFFE_X509_SVID_ID requires ADAE_SPIFFE_WORKLOAD_API_SOCKET")
            if not Path(self.spire_workload_api_socket).is_absolute():
                raise HostIntegrationError("ADAE_SPIFFE_WORKLOAD_API_SOCKET must be an absolute Unix socket path")
            try:
                x509_identity = parse_spiffe_id(self.transport_x509_svid_id)
            except ValueError as exc:
                raise HostIntegrationError("configured X.509-SVID SPIFFE ID is invalid") from exc
            if not x509_identity.path:
                raise HostIntegrationError("configured X.509-SVID SPIFFE ID must include a workload path")
            if not self.transport_trust_domain or x509_identity.trust_domain != self.transport_trust_domain:
                raise HostIntegrationError("configured X.509-SVID SPIFFE ID must match ADAE_TRANSPORT_TRUST_DOMAIN")
        if self.require_cross_layer_binding:
            required_binding = {
                "ADAE_SPIFFE_WORKLOAD_API_SOCKET": self.spire_workload_api_socket,
                "ADAE_TRANSPORT_TRUST_DOMAIN": self.transport_trust_domain,
                "ADAE_TRANSPORT_SVID_AUDIENCE": self.transport_svid_audience,
                "ADAE_CROSS_LAYER_ROOT_KEYS_FILE": self.cross_layer_root_keys_file,
                "ADAE_CROSS_LAYER_POLICY_FILE": self.cross_layer_policy_file,
            }
            missing_binding = [name for name, value in required_binding.items() if not value]
            if missing_binding:
                raise HostIntegrationError("cross-layer enforcement is missing host settings: " + ", ".join(missing_binding))
            socket_path = Path(self.spire_workload_api_socket or "")
            if not socket_path.is_absolute():
                raise HostIntegrationError("ADAE_SPIFFE_WORKLOAD_API_SOCKET must be an absolute Unix socket path")
            if not Path(self.cross_layer_root_keys_file or "").is_absolute() or not Path(self.cross_layer_policy_file or "").is_absolute():
                raise HostIntegrationError("cross-layer root-key and policy file paths must be absolute")
            if self.transport_trust_domain != self.executor_trust_domain:
                raise HostIntegrationError("transport and executor SPIFFE trust domains must match for the configured Workload API client")


@dataclass(slots=True)
class ProductionHostRuntime:
    """Configured MCP ASGI runtime; external process manager owns HTTP serving."""

    ledger: PostgresLedger
    authorization_backend: PostgresMcpAuthorizationBackend
    execution_gateway: ExecutionGateway
    token_verifier: Any
    server: Any
    schema_report: Mapping[str, Any]
    workload_api_client: SpiffeWorkloadApiClient | None = None
    x509_workload_api_client: SpiffeX509WorkloadApiClient | None = None
    cross_layer_verifier: CrossLayerBindingVerifier | None = None
    _app: Any = None

    @property
    def app(self):
        if self._app is None:
            self._app = self.server.streamable_http_app()
        return self._app

    async def close(self) -> None:
        try:
            if self.x509_workload_api_client is not None:
                await self.x509_workload_api_client.close()
        finally:
            try:
                if self.workload_api_client is not None:
                    await self.workload_api_client.close()
            finally:
                await self.ledger.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        await self.close()


async def create_production_runtime(
    *,
    config: ProductionHostConfig,
    svid_provider: VerifiedSpiffeJwtSvidProvider | None = None,
    adapters: Sequence[Any],
    attestation: HostAttestation,
    token_verifier: Any | None = None,
    workload_api_client: SpiffeWorkloadApiClient | None = None,
    x509_workload_api_client: SpiffeX509WorkloadApiClient | None = None,
    database_password_provider: Any | None = None,
    receipt_signer: Any | None = None,
    ledger_factory: Any = PostgresLedger,
    replay_guard: Any | None = None,
) -> ProductionHostRuntime:
    """Build the customer-host MCP runtime after verifying every startup dependency.

    This function opens the configured database but never applies migrations,
    creates cloud resources, or installs payment credentials. Customer adapters
    and the SPIFFE material source must be supplied by the deployment host.
    """
    config.validate()
    if not all(callable(getattr(attestation, name, None)) for name in ("peer", "acceptance")):
        raise HostIntegrationError("request-scoped peer and responsibility provider required")
    if receipt_signer is None:
        raise HostIntegrationError("a durable Ed25519 receipt signer must be injected by the deployment host")
    if (
        getattr(receipt_signer, "algorithm", None) != "EdDSA"
        or not callable(getattr(receipt_signer, "sign", None))
        or not callable(getattr(receipt_signer, "verify", None))
        or not callable(getattr(receipt_signer, "public_jwk", None))
        or not isinstance(getattr(receipt_signer, "kid", None), str)
        or not receipt_signer.kid
    ):
        raise HostIntegrationError("receipt signer must expose EdDSA, a stable kid, sign, verify, and public_jwk")
    public_jwk = receipt_signer.public_jwk()
    if (
        not isinstance(public_jwk, Mapping)
        or public_jwk.get("kty") != "OKP"
        or public_jwk.get("crv") != "Ed25519"
        or public_jwk.get("kid") != receipt_signer.kid
        or not isinstance(public_jwk.get("x"), str)
    ):
        raise HostIntegrationError("receipt signer public key must be a matching Ed25519 OKP JWK")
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
        receipt_signer=receipt_signer,
        **({"tenant_count_scopes": config.tenant_count_scopes} if config.tenant_count_scopes is not None else {}),
    )
    opened = False
    try:
        await ledger.open()
        opened = True
        readiness = await ledger.assert_runtime_schema_ready(require_tls=config.require_database_tls)
        active_x509_workload_client = x509_workload_api_client
        if active_x509_workload_client is None and config.transport_x509_svid_id:
            active_x509_workload_client = SpiffeX509WorkloadApiClient(
                socket_path=str(config.spire_workload_api_socket),
                spiffe_id=config.transport_x509_svid_id,
            )
        if active_x509_workload_client is not None:
            await active_x509_workload_client.start()
            active_x509_workload_client.get_bundle(parse_spiffe_id(config.transport_x509_svid_id or active_x509_workload_client.spiffe_id).trust_domain)
            active_x509_workload_client.get_svid()
        active_workload_client = workload_api_client
        if active_workload_client is None and config.spire_workload_api_socket:
            active_workload_client = SpiffeWorkloadApiClient(
                socket_path=config.spire_workload_api_socket,
                spiffe_id=config.executor_spiffe_id,
            )
        if active_workload_client is not None:
            await active_workload_client.start()
        if svid_provider is None and active_workload_client is not None:
            svid_provider = RefreshingSpiffeJwtSvidProvider(
                source=active_workload_client,
                trust_domain=config.executor_trust_domain,
                expected_spiffe_id=config.executor_spiffe_id,
                audience=config.executor_svid_audience,
            )
        if svid_provider is None:
            raise HostIntegrationError("a verified SPIFFE JWT-SVID provider or live Workload API socket is required")
        if config.require_cross_layer_binding and active_workload_client is None:
            raise HostIntegrationError("cross-layer enforcement requires a live SPIFFE Workload API client")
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
            allow_insecure_localhost=config.allow_insecure_localhost,
        )
        cross_layer_verifier = None
        if config.require_cross_layer_binding:
            root_document = _load_private_runtime_json(
                config.cross_layer_root_keys_file or "", label="cross-layer root-key"
            )
            policy_document = _load_private_runtime_json(
                config.cross_layer_policy_file or "", label="cross-layer relay-policy"
            )
            root_keys = root_document.get("keys", root_document)
            if not isinstance(root_keys, Mapping) or not root_keys:
                raise HostIntegrationError("cross-layer root-key file must contain a non-empty JWK map")
            relay_policy = policy_document.get("relay_policy")
            if not isinstance(relay_policy, Mapping) or not relay_policy:
                raise HostIntegrationError("cross-layer policy file must contain a relay_policy object")
            policy_fields = {
                "policy_id": policy_document.get("policy_id"),
                "policy_version": policy_document.get("policy_version"),
                "expected_root_issuer": policy_document.get("expected_root_issuer"),
                "application_audience": policy_document.get("application_audience"),
            }
            invalid_fields = [
                field for field, value in policy_fields.items()
                if not isinstance(value, str) or not value
            ]
            if invalid_fields:
                raise HostIntegrationError(
                    "cross-layer relay-policy file has missing or invalid fields: " + ", ".join(invalid_fields)
                )
            policy_id = policy_fields["policy_id"]
            policy_version = policy_fields["policy_version"]
            expected_root_issuer = policy_fields["expected_root_issuer"]
            application_audience = policy_fields["application_audience"]
            cross_layer_verifier = CrossLayerBindingVerifier(
                bundle_provider=active_workload_client,
                trust_domain=str(config.transport_trust_domain),
                expected_svid_audience=str(config.transport_svid_audience),
                trusted_root_keys=root_keys,
                expected_root_issuer=expected_root_issuer,
                application_audience=application_audience,
                relay_policy=relay_policy,
                relay_policy_id=policy_id,
                relay_policy_version=policy_version,
            )
        backend = PostgresMcpAuthorizationBackend(
            ledger=ledger,
            executor_svid=initial_svid,
            attestation=attestation,
            executor_svid_audience=config.executor_svid_audience,
            executor_svid_provider=svid_provider,
            max_revocation_cache_age_seconds=config.max_revocation_cache_age_seconds,
            require_cross_layer_binding=config.require_cross_layer_binding,
            require_argument_constraints=config.require_argument_constraints,
        )
        gateway = ExecutionGateway(
            ledger=ledger,
            executor_svid=initial_svid,
            attestation=attestation,
            executor_svid_audience=config.executor_svid_audience,
            executor_svid_provider=svid_provider,
            adapters=list(adapters),
            require_cross_layer_binding=config.require_cross_layer_binding,
            replay_guard=replay_guard,
        )
        server = create_adae_mcp_server(
            backend=backend,
            token_verifier=verifier,
            issuer_url=config.authorization_server_url,
            resource_server_url=config.resource_server_url,
            allow_insecure_localhost=config.allow_insecure_localhost,
            execution_gateway=gateway,
            cross_layer_verifier=cross_layer_verifier,
            require_cross_layer_binding=config.require_cross_layer_binding,
            version=package_version(),
        )
        return ProductionHostRuntime(
            ledger=ledger,
            authorization_backend=backend,
            execution_gateway=gateway,
            token_verifier=verifier,
            server=server,
            schema_report=readiness,
            workload_api_client=active_workload_client,
            x509_workload_api_client=active_x509_workload_client,
            cross_layer_verifier=cross_layer_verifier,
        )
    except Exception:
        if 'active_x509_workload_client' in locals() and active_x509_workload_client is not None:
            await active_x509_workload_client.close()
        if 'active_workload_client' in locals() and active_workload_client is not None:
            await active_workload_client.close()
        if opened:
            await ledger.close()
        raise
