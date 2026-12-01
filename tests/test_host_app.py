from __future__ import annotations

import asyncio

import pytest

from ada_ledger.host import (
    HostStartupError,
    ManagedRuntimeASGI,
    create_host_app_from_env,
    load_runtime_factory,
)


class FakeLedger:
    def __init__(self, ready: bool = True):
        self.ready = ready
        self.checks = 0

    async def health_check(self):
        self.checks += 1
        return self.ready


class FakeRuntime:
    def __init__(self, *, ready: bool = True):
        self.ledger = FakeLedger(ready)
        self.closed = False
        self.app = self.inner_app

    async def inner_app(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        elif scope["type"] == "http":
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"mcp"})

    async def close(self):
        self.closed = True


async def request(app, path: str, method: str = "GET", headers=None):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    await app({
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": headers or [],
        "server": ("test", 443),
        "client": ("127.0.0.1", 1234),
    }, receive, send)
    return sent


@pytest.mark.asyncio
async def test_health_routes_are_available_and_ready_checks_database():
    runtime = FakeRuntime(ready=True)
    app = ManagedRuntimeASGI(lambda: runtime)

    live = await request(app, "/health/live")
    ready_before_start = await request(app, "/health/ready")
    assert live[0]["status"] == 200
    assert ready_before_start[0]["status"] == 503

    incoming = asyncio.Queue()
    outgoing = asyncio.Queue()

    async def lifespan_receive():
        return await incoming.get()

    async def lifespan_send(message):
        await outgoing.put(message)

    task = asyncio.create_task(app({"type": "lifespan"}, lifespan_receive, lifespan_send))
    await incoming.put({"type": "lifespan.startup"})
    assert (await outgoing.get())["type"] == "lifespan.startup.complete"
    ready = await request(app, "/health/ready")
    assert ready[0]["status"] == 200
    assert runtime.ledger.checks == 1
    await incoming.put({"type": "lifespan.shutdown"})
    assert (await outgoing.get())["type"] == "lifespan.shutdown.complete"
    await task
    assert runtime.closed is True


@pytest.mark.asyncio
async def test_mcp_requests_fail_closed_before_runtime_startup():
    app = ManagedRuntimeASGI(lambda: FakeRuntime())
    response = await request(app, "/mcp", method="POST")
    assert response[0]["status"] == 503


@pytest.mark.asyncio
async def test_database_unready_returns_generic_readiness_failure():
    runtime = FakeRuntime(ready=False)
    app = ManagedRuntimeASGI(lambda: runtime)
    incoming = asyncio.Queue()
    outgoing = asyncio.Queue()

    async def lifespan_receive():
        return await incoming.get()

    async def lifespan_send(message):
        await outgoing.put(message)

    task = asyncio.create_task(app({"type": "lifespan"}, lifespan_receive, lifespan_send))
    await incoming.put({"type": "lifespan.startup"})
    assert (await outgoing.get())["type"] == "lifespan.startup.complete"
    response = await request(app, "/health/ready")
    assert response[0]["status"] == 503
    assert response[1]["body"] == b"not ready"
    await incoming.put({"type": "lifespan.shutdown"})
    assert (await outgoing.get())["type"] == "lifespan.shutdown.complete"
    await task


@pytest.mark.asyncio
async def test_factory_startup_failure_is_reported_without_starting_mcp():
    async def broken_factory():
        raise RuntimeError("database password must not leak")

    app = ManagedRuntimeASGI(broken_factory)
    messages = []

    async def receive():
        return {"type": "lifespan.startup"}

    async def send(message):
        messages.append(message)

    await app({"type": "lifespan"}, receive, send)
    assert messages[0]["type"] == "lifespan.startup.failed"
    assert "database password" not in messages[0]["message"]


def test_runtime_factory_loader_accepts_a_trusted_python_callable():
    factory = load_runtime_factory("math:sqrt")
    assert factory(16) == 4


def test_runtime_factory_loader_rejects_invalid_module_function_specifications():
    with pytest.raises(HostStartupError, match="module:function"):
        load_runtime_factory("math")
    with pytest.raises(HostStartupError, match="could not be loaded"):
        load_runtime_factory("adae_module_that_does_not_exist:factory")
    with pytest.raises(HostStartupError, match="not callable"):
        load_runtime_factory("math:pi")


@pytest.mark.asyncio
async def test_origin_requires_edge_secret_before_forwarding_mcp_requests():
    edge_secret = "e" * 64
    runtime = FakeRuntime()
    app = ManagedRuntimeASGI(lambda: runtime, edge_secret=edge_secret)
    incoming = asyncio.Queue()
    outgoing = asyncio.Queue()

    async def lifespan_receive():
        return await incoming.get()

    async def lifespan_send(message):
        await outgoing.put(message)

    task = asyncio.create_task(app({"type": "lifespan"}, lifespan_receive, lifespan_send))
    await incoming.put({"type": "lifespan.startup"})
    assert (await outgoing.get())["type"] == "lifespan.startup.complete"

    denied = await request(app, "/mcp", method="POST")
    wrong = await request(app, "/mcp", method="POST", headers=[(b"x-adae-edge-authorization", b"wrong-secret")])
    duplicated = await request(app, "/mcp", method="POST", headers=[
        (b"x-adae-edge-authorization", edge_secret.encode()),
        (b"x-adae-edge-authorization", edge_secret.encode()),
    ])
    allowed = await request(app, "/mcp", method="POST", headers=[(b"x-adae-edge-authorization", edge_secret.encode())])
    assert denied[0]["status"] == 403
    assert wrong[0]["status"] == 403
    assert duplicated[0]["status"] == 403
    assert allowed[0]["status"] == 200

    await incoming.put({"type": "lifespan.shutdown"})
    assert (await outgoing.get())["type"] == "lifespan.shutdown.complete"
    await task


def test_cloudflare_origin_secret_is_required_by_default(monkeypatch):
    monkeypatch.setenv("ADAE_HOST_FACTORY", "math:sqrt")
    monkeypatch.delenv("ADAE_EDGE_SHARED_SECRET", raising=False)
    monkeypatch.delenv("ADAE_REQUIRE_EDGE_AUTH", raising=False)
    with pytest.raises(HostStartupError, match="ADAE_EDGE_SHARED_SECRET"):
        create_host_app_from_env()
    monkeypatch.setenv("ADAE_EDGE_SHARED_SECRET", "e" * 64)
    app = create_host_app_from_env()
    assert app._edge_secret == "e" * 64


def test_edge_origin_auth_can_only_be_disabled_explicitly(monkeypatch):
    monkeypatch.setenv("ADAE_HOST_FACTORY", "math:sqrt")
    monkeypatch.setenv("ADAE_REQUIRE_EDGE_AUTH", "false")
    monkeypatch.delenv("ADAE_EDGE_SHARED_SECRET", raising=False)
    app = create_host_app_from_env()
    assert app._edge_secret is None


def test_edge_secret_must_be_ascii_for_constant_time_comparison():
    with pytest.raises(ValueError, match="ASCII"):
        ManagedRuntimeASGI(lambda: None, edge_secret="界" * 32)


def test_host_factory_refuses_cross_layer_enforcement_without_required_mtls(monkeypatch):
    from ada_ledger.host import HostStartupError, create_host_app_from_env

    monkeypatch.setenv("ADAE_HOST_FACTORY", "math:sqrt")
    monkeypatch.setenv("ADAE_REQUIRE_EDGE_AUTH", "false")
    monkeypatch.setenv("ADAE_REQUIRE_MTLS", "false")
    monkeypatch.setenv("ADAE_REQUIRE_CROSS_LAYER_BINDING", "true")
    with pytest.raises(HostStartupError, match="requires ADAE_REQUIRE_MTLS=true"):
        create_host_app_from_env()


def test_host_factory_supports_spiRE_mtls_rotation_without_static_certificate_files(monkeypatch):
    from ada_ledger.host import create_host_app_from_env

    monkeypatch.setenv("ADAE_HOST_FACTORY", "math:sqrt")
    monkeypatch.setenv("ADAE_REQUIRE_EDGE_AUTH", "false")
    monkeypatch.setenv("ADAE_REQUIRE_MTLS", "true")
    monkeypatch.setenv("ADAE_SPIFFE_WORKLOAD_API_SOCKET", "/run/spire/sockets/agent.sock")
    monkeypatch.setenv("ADAE_SPIFFE_X509_SVID_ID", "spiffe://example.org/ns/production/sa/adae-gateway")
    monkeypatch.setenv("ADAE_MTLS_SERVER_NAME", "adae.example.org")
    monkeypatch.setenv("ADAE_TRANSPORT_TRUST_DOMAIN", "example.org")
    monkeypatch.setenv("ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS", "spiffe://example.org/ns/production/sa/client")
    monkeypatch.delenv("ADAE_MTLS_SERVER_CERTFILE", raising=False)
    monkeypatch.delenv("ADAE_MTLS_SERVER_KEYFILE", raising=False)
    monkeypatch.delenv("ADAE_MTLS_CA_FILE", raising=False)

    app = create_host_app_from_env()
    assert app._x509_server_spiffe_id == "spiffe://example.org/ns/production/sa/adae-gateway"
    assert app._x509_trust_domain == "example.org"
    assert app._transport_peer_verifier is None


def test_host_factory_rejects_spiffe_rotation_identity_from_wrong_trust_domain(monkeypatch):
    from ada_ledger.host import HostStartupError, create_host_app_from_env

    monkeypatch.setenv("ADAE_HOST_FACTORY", "math:sqrt")
    monkeypatch.setenv("ADAE_REQUIRE_EDGE_AUTH", "false")
    monkeypatch.setenv("ADAE_REQUIRE_MTLS", "true")
    monkeypatch.setenv("ADAE_SPIFFE_WORKLOAD_API_SOCKET", "/run/spire/sockets/agent.sock")
    monkeypatch.setenv("ADAE_SPIFFE_X509_SVID_ID", "spiffe://other.example/ns/production/sa/adae-gateway")
    monkeypatch.setenv("ADAE_MTLS_SERVER_NAME", "adae.example.org")
    monkeypatch.setenv("ADAE_TRANSPORT_TRUST_DOMAIN", "example.org")
    monkeypatch.setenv("ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS", "spiffe://example.org/ns/production/sa/client")
    with pytest.raises(HostStartupError, match="must be a workload ID in ADAE_TRANSPORT_TRUST_DOMAIN"):
        create_host_app_from_env()


def test_host_factory_requires_server_dns_name_for_spiffe_rotation(monkeypatch):
    from ada_ledger.host import HostStartupError, create_host_app_from_env

    monkeypatch.setenv("ADAE_HOST_FACTORY", "math:sqrt")
    monkeypatch.setenv("ADAE_REQUIRE_EDGE_AUTH", "false")
    monkeypatch.setenv("ADAE_REQUIRE_MTLS", "true")
    monkeypatch.setenv("ADAE_SPIFFE_WORKLOAD_API_SOCKET", "/run/spire/sockets/agent.sock")
    monkeypatch.setenv("ADAE_SPIFFE_X509_SVID_ID", "spiffe://example.org/ns/production/sa/adae-gateway")
    monkeypatch.delenv("ADAE_MTLS_SERVER_NAME", raising=False)
    monkeypatch.setenv("ADAE_TRANSPORT_TRUST_DOMAIN", "example.org")
    monkeypatch.setenv("ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS", "spiffe://example.org/ns/production/sa/client")
    with pytest.raises(HostStartupError, match="ADAE_MTLS_SERVER_NAME"):
        create_host_app_from_env()
