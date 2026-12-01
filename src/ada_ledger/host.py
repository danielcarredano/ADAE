from __future__ import annotations

import asyncio
import importlib
import inspect
import logging
import os
import secrets
import ssl
import stat
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .canonical_json import sha256_json
from .host_runtime import ProductionHostRuntime
from .x509_svid import SpiffeX509SvidError, SpiffeX509SvidVerifier

logger = logging.getLogger(__name__)


class HostStartupError(RuntimeError):
    """The configured production runtime factory is invalid or unavailable."""


RuntimeFactory = Callable[[], ProductionHostRuntime | Awaitable[ProductionHostRuntime]]


@dataclass(frozen=True, slots=True)
class HostMtlsConfig:
    server_certfile: str
    server_keyfile: str
    trust_bundle_file: str
    verifier: SpiffeX509SvidVerifier


def _read_host_identity_file(path_value: str, *, secret: bool, maximum_bytes: int = 512 * 1024) -> bytes:
    path = Path(path_value)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise HostStartupError(f"ADAE mTLS identity file {path.name} is unavailable") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= maximum_bytes:
            raise HostStartupError(f"ADAE mTLS identity file {path.name} has an invalid type or size")
        if secret and info.st_mode & 0o077:
            raise HostStartupError(f"ADAE mTLS private key {path.name} must not be group/world accessible")
        if not secret and info.st_mode & 0o022:
            raise HostStartupError(f"ADAE mTLS trust/certificate file {path.name} must not be group/world writable")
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
            raise HostStartupError(f"ADAE mTLS identity file {path.name} exceeds its size limit")
        return content
    finally:
        os.close(descriptor)


def _load_host_mtls_config(environ: dict[str, str] | os._Environ[str] | None = None) -> HostMtlsConfig | None:
    env = os.environ if environ is None else environ
    enabled = env.get("ADAE_REQUIRE_MTLS", "false").lower()
    if enabled not in {"true", "false", "1", "0", "yes", "no"}:
        raise HostStartupError("ADAE_REQUIRE_MTLS must be true or false")
    if enabled not in {"true", "1", "yes"}:
        return None
    required = (
        "ADAE_MTLS_SERVER_CERTFILE", "ADAE_MTLS_SERVER_KEYFILE",
        "ADAE_MTLS_CA_FILE", "ADAE_TRANSPORT_TRUST_DOMAIN",
        "ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS",
    )
    missing = [name for name in required if not env.get(name)]
    if missing:
        raise HostStartupError("missing mTLS host settings: " + ", ".join(missing))
    certfile = env["ADAE_MTLS_SERVER_CERTFILE"]
    keyfile = env["ADAE_MTLS_SERVER_KEYFILE"]
    trust_file = env["ADAE_MTLS_CA_FILE"]
    trust_bundle = _read_host_identity_file(trust_file, secret=False)
    _read_host_identity_file(certfile, secret=False)
    _read_host_identity_file(keyfile, secret=True)
    allowed_ids = tuple(item.strip() for item in env["ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS"].split(",") if item.strip())
    if not allowed_ids:
        raise HostStartupError("ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS must contain at least one SPIFFE ID")
    try:
        verifier = SpiffeX509SvidVerifier(
            trust_bundle_pem=trust_bundle,
            trust_domain=env["ADAE_TRANSPORT_TRUST_DOMAIN"],
            allowed_spiffe_ids=allowed_ids,
        )
    except (ValueError, TypeError) as exc:
        raise HostStartupError("ADAE mTLS SPIFFE trust settings are invalid") from exc
    return HostMtlsConfig(
        server_certfile=certfile,
        server_keyfile=keyfile,
        trust_bundle_file=trust_file,
        verifier=verifier,
    )


def load_runtime_factory(specification: str) -> RuntimeFactory:
    """Load a trusted deployment-owned module:function runtime factory."""
    if not isinstance(specification, str) or specification.count(":") != 1:
        raise HostStartupError("ADAE_HOST_FACTORY must use the module:function format")
    module_name, attribute_name = specification.split(":", 1)
    if not module_name or not attribute_name or any(not part.isidentifier() for part in module_name.split(".")) or not attribute_name.isidentifier():
        raise HostStartupError("ADAE_HOST_FACTORY must identify a Python module and callable")
    try:
        module = importlib.import_module(module_name)
        factory = getattr(module, attribute_name)
    except (ImportError, AttributeError) as exc:
        raise HostStartupError("configured ADAE host factory could not be loaded") from exc
    if not callable(factory):
        raise HostStartupError("configured ADAE host factory is not callable")
    return factory


class ManagedRuntimeASGI:
    """Serve a host-built ADAE runtime with explicit ASGI lifespan ownership.

    The factory is deployment-owned because customer execution adapters,
    identity sources and trust configuration must never be guessed by ADAE.
    The inner MCP ASGI lifespan is forwarded so its session manager starts and
    shuts down normally. Database readiness errors are intentionally generic.
    """

    def __init__(
        self,
        runtime_factory: RuntimeFactory,
        *,
        edge_secret: str | None = None,
        transport_peer_verifier: SpiffeX509SvidVerifier | None = None,
        require_cross_layer_binding: bool = False,
    ) -> None:
        if not callable(runtime_factory):
            raise TypeError("runtime_factory must be callable")
        if edge_secret is not None and (not isinstance(edge_secret, str) or not edge_secret.isascii() or len(edge_secret) < 32):
            raise ValueError('edge_secret must contain at least 32 ASCII characters')
        self._runtime_factory = runtime_factory
        self._edge_secret = edge_secret
        self._transport_peer_verifier = transport_peer_verifier
        if not isinstance(require_cross_layer_binding, bool):
            raise TypeError("require_cross_layer_binding must be boolean")
        self._require_cross_layer_binding = require_cross_layer_binding
        self._runtime: ProductionHostRuntime | Any | None = None

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await self._run_lifespan(scope, receive, send)
            return
        if scope_type == "http":
            path = scope.get("path", "")
            method = scope.get("method", "GET")
            if path == "/health/live" and method == "GET":
                await self._respond(send, 200, b"ok")
                return
            if path == "/health/ready" and method == "GET":
                runtime = self._runtime
                if runtime is None:
                    await self._respond(send, 503, b"not ready")
                    return
                ready = await runtime.ledger.health_check()
                await self._respond(send, 200 if ready else 503, b"ready" if ready else b"not ready")
                return
            if self._edge_secret is not None:
                edge_headers = [
                    value for name, value in scope.get("headers", [])
                    if name.lower() == b"x-adae-edge-authorization"
                ]
                if len(edge_headers) != 1:
                    await self._respond(send, 403, b"edge authorization required")
                    return
                try:
                    supplied_secret = edge_headers[0].decode("utf-8")
                except UnicodeDecodeError:
                    await self._respond(send, 403, b"edge authorization required")
                    return
                if not secrets.compare_digest(supplied_secret, self._edge_secret):
                    await self._respond(send, 403, b"edge authorization required")
                    return
            if self._transport_peer_verifier is not None:
                try:
                    verified_peer = self._transport_peer_verifier.verify_asgi_tls_scope(scope)
                    state = scope.setdefault("state", {})
                    if not isinstance(state, dict):
                        raise SpiffeX509SvidError("ASGI request state is unavailable")
                    client_endpoint = scope.get("client")
                    server_endpoint = scope.get("server")
                    if (
                        not isinstance(client_endpoint, (tuple, list))
                        or len(client_endpoint) < 2
                        or not isinstance(server_endpoint, (tuple, list))
                        or len(server_endpoint) < 2
                    ):
                        raise SpiffeX509SvidError("live TLS socket endpoints are unavailable")
                    state["adae_verified_transport_peer"] = verified_peer
                    state["adae_transport_connection_id"] = sha256_json({
                        "client": [str(client_endpoint[0]), int(client_endpoint[1])],
                        "server": [str(server_endpoint[0]), int(server_endpoint[1])],
                        "peer_sha256": verified_peer.sha256_fingerprint,
                    })
                except SpiffeX509SvidError:
                    await self._respond(send, 403, b"mutual TLS workload identity required")
                    return
            runtime = self._runtime
            if runtime is None:
                await self._respond(send, 503, b"service unavailable")
                return
            await runtime.app(scope, receive, send)
            return
        raise RuntimeError(f"unsupported ASGI scope type: {scope_type!r}")

    @staticmethod
    async def _respond(send: Any, status: int, body: bytes) -> None:
        headers = [
            (b"content-type", b"text/plain; charset=utf-8"),
            (b"cache-control", b"no-store"),
            (b"x-content-type-options", b"nosniff"),
        ]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def _run_lifespan(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        runtime = None
        child_task: asyncio.Task[None] | None = None
        child_receive: asyncio.Queue[dict[str, Any]] | None = None
        child_send: asyncio.Queue[dict[str, Any]] | None = None

        while True:
            event = await receive()
            event_type = event.get("type")
            if event_type == "lifespan.startup":
                try:
                    candidate = self._runtime_factory()
                    runtime = await candidate if inspect.isawaitable(candidate) else candidate
                    if runtime is None or not callable(getattr(runtime, "close", None)) or not callable(getattr(runtime, "app", None)):
                        raise HostStartupError("runtime factory must return an object with an ASGI app and close method")
                    runtime_ledger = getattr(runtime, "ledger", None)
                    if not callable(getattr(runtime_ledger, "health_check", None)):
                        raise HostStartupError("runtime factory must return a ledger with a health check")
                    if self._require_cross_layer_binding:
                        if self._transport_peer_verifier is None:
                            raise HostStartupError("cross-layer runtime requires a live mTLS transport verifier")
                        cross_layer = getattr(runtime, "cross_layer_verifier", None)
                        if cross_layer is None:
                            raise HostStartupError("cross-layer runtime factory did not install a trusted binding verifier")
                        if getattr(cross_layer, "trust_domain", None) != self._transport_peer_verifier.trust_domain:
                            raise HostStartupError("cross-layer and mTLS transport trust domains do not match")
                        relay_peers = set(getattr(cross_layer, "relay_policy", {}))
                        if not relay_peers or not relay_peers.issubset(self._transport_peer_verifier.allowed_spiffe_ids):
                            raise HostStartupError("mTLS certificate allowlist does not cover the configured relay policy peers")
                    child_receive = asyncio.Queue()
                    child_send = asyncio.Queue()
                    child_task = asyncio.create_task(runtime.app(scope, child_receive.get, child_send.put))
                    self._runtime = runtime
                    await child_receive.put(event)
                    child_event = await child_send.get()
                    if child_event.get("type") == "lifespan.startup.failed":
                        await runtime.close()
                        self._runtime = None
                    await send(child_event)
                    if child_event.get("type") != "lifespan.startup.complete":
                        if child_task is not None:
                            await child_task
                        return
                except Exception as exc:  # noqa: BLE001 - any host dependency failure must fail startup closed
                    self._runtime = None
                    if runtime is not None:
                        try:
                            await runtime.close()
                        except Exception as cleanup_exc:  # noqa: BLE001 - preserve the original startup failure
                            logger.error("ADAE runtime cleanup failed (%s)", type(cleanup_exc).__name__)
                    await send({
                        "type": "lifespan.startup.failed",
                        "message": f"ADAE host startup failed ({type(exc).__name__})",
                    })
                    return
            elif event_type == "lifespan.shutdown":
                if runtime is None or child_receive is None or child_send is None or child_task is None:
                    await send({"type": "lifespan.shutdown.complete"})
                    return
                await child_receive.put(event)
                child_event = await child_send.get()
                await child_task
                try:
                    await runtime.close()
                    response = child_event
                except Exception as exc:  # noqa: BLE001 - cleanup failure must not be reported as healthy shutdown
                    response = {
                        "type": "lifespan.shutdown.failed",
                        "message": f"ADAE host shutdown failed ({type(exc).__name__})",
                    }
                self._runtime = None
                await send(response)
                return
            else:
                await send({
                    "type": "lifespan.startup.failed",
                    "message": "unsupported ASGI lifespan event",
                })
                return


def create_host_app_from_env() -> ManagedRuntimeASGI:
    """Construct the serving app from a deployment-owned runtime factory."""
    specification = os.environ.get("ADAE_HOST_FACTORY", "")
    if not specification:
        raise HostStartupError("ADAE_HOST_FACTORY is required; supply a trusted module:function factory")
    edge_auth_required = os.environ.get("ADAE_REQUIRE_EDGE_AUTH", "true").lower()
    if edge_auth_required not in {"true", "false"}:
        raise HostStartupError("ADAE_REQUIRE_EDGE_AUTH must be true or false")
    edge_secret = os.environ.get("ADAE_EDGE_SHARED_SECRET")
    if edge_auth_required == "true" and (edge_secret is None or not edge_secret.isascii() or len(edge_secret) < 32):
        raise HostStartupError("ADAE_EDGE_SHARED_SECRET must contain at least 32 ASCII characters when edge authorization is required")
    mtls = _load_host_mtls_config()
    cross_layer_required = os.environ.get("ADAE_REQUIRE_CROSS_LAYER_BINDING", "false").lower()
    if cross_layer_required not in {"true", "false", "1", "0", "yes", "no"}:
        raise HostStartupError("ADAE_REQUIRE_CROSS_LAYER_BINDING must be true or false")
    if cross_layer_required in {"true", "1", "yes"} and mtls is None:
        raise HostStartupError("cross-layer identity enforcement requires ADAE_REQUIRE_MTLS=true")
    return ManagedRuntimeASGI(
        load_runtime_factory(specification),
        edge_secret=edge_secret if edge_auth_required == "true" else None,
        transport_peer_verifier=mtls.verifier if mtls is not None else None,
        require_cross_layer_binding=cross_layer_required in {"true", "1", "yes"},
    )


def main() -> None:
    """Run ADAE's MCP host under Uvicorn."""
    try:
        import uvicorn
    except ImportError as exc:  # pragma: no cover - exercised in host extra environments
        raise RuntimeError("Install ADAE with the [host] extra to run the ASGI host") from exc
    port_text = os.environ.get("PORT", "8080")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise HostStartupError("PORT must be an integer") from exc
    if not 1 <= port <= 65535:
        raise HostStartupError("PORT must be between 1 and 65535")
    app = create_host_app_from_env()
    mtls = _load_host_mtls_config()
    host = os.environ.get("HOST", "0.0.0.0")
    if mtls is not None:
        try:
            import anyio
            from anycorn import serve
            from anycorn.config import Config
        except ImportError as exc:  # pragma: no cover - exercised in mTLS host-extra environments
            raise RuntimeError("Install ADAE with the [host] extra to serve mTLS requests") from exc
        config = Config()
        config.bind = [f"{host}:{port}"]
        config.certfile = mtls.server_certfile
        config.keyfile = mtls.server_keyfile
        config.ca_certs = mtls.trust_bundle_file
        config.verify_mode = ssl.CERT_REQUIRED
        anyio.run(serve, app, config)
        return
    uvicorn.run(
        app,
        host=host,
        port=port,
        lifespan="on",
        proxy_headers=False,
        access_log=False,
    )
