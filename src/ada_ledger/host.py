from __future__ import annotations

import asyncio
import importlib
import inspect
import logging
import os
import secrets
from collections.abc import Awaitable, Callable
from typing import Any

from .host_runtime import ProductionHostRuntime

logger = logging.getLogger(__name__)


class HostStartupError(RuntimeError):
    """The configured production runtime factory is invalid or unavailable."""


RuntimeFactory = Callable[[], ProductionHostRuntime | Awaitable[ProductionHostRuntime]]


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

    def __init__(self, runtime_factory: RuntimeFactory, *, edge_secret: str | None = None) -> None:
        if not callable(runtime_factory):
            raise TypeError("runtime_factory must be callable")
        if edge_secret is not None and (not isinstance(edge_secret, str) or not edge_secret.isascii() or len(edge_secret) < 32):
            raise ValueError('edge_secret must contain at least 32 ASCII characters')
        self._runtime_factory = runtime_factory
        self._edge_secret = edge_secret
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
    return ManagedRuntimeASGI(
        load_runtime_factory(specification),
        edge_secret=edge_secret if edge_auth_required == "true" else None,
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
    uvicorn.run(
        create_host_app_from_env(),
        host=os.environ.get("HOST", "0.0.0.0"),
        port=port,
        lifespan="on",
        proxy_headers=False,
        access_log=False,
    )
