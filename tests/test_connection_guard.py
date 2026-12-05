"""Per-request revocation on keep-alive connections (H3 connection hook)."""
from __future__ import annotations

import asyncio
import gc
import json
import os
import socket
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ada_ledger.connection_guard import (
    ConnectionRegistry,
    ConnectionState,
    RevocationConnectionGuard,
    TransportIdentity,
    asgi_tls_peer_identity,
    certificate_thumbprint,
    connection_key,
    spiffe_id_from_certificate,
    with_anycorn_connection_state,
)
from ada_ledger.revocation_subjects import (
    certificate_subject_digest,
    principal_subject_digest,
)

PEER = "spiffe://agents.example.org/ns/prod/agent-c"
TENANT = "00000000-0000-0000-0000-0000000000aa"


def make_svid_certificate(spiffe_id: str = PEER, extra_uris=()):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPIRE")])
    now = datetime.now(UTC)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
               .not_valid_after(now + timedelta(hours=1)))
    uris = [x509.UniformResourceIdentifier(spiffe_id), *(x509.UniformResourceIdentifier(u) for u in extra_uris)]
    builder = builder.add_extension(x509.SubjectAlternativeName(uris), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER), cert.public_bytes(serialization.Encoding.PEM).decode()


class MemoryOracle:
    def __init__(self):
        self.revoked: set[str] = set()
        self.epoch = 4
        self.calls = 0
        self.fail = False

    async def revoked_subjects(self, *, tenant_id, subject_digests):
        self.calls += 1
        if self.fail:
            raise RuntimeError("database unavailable")
        assert tenant_id == TENANT
        return self.revoked.intersection(subject_digests)

    async def current_epoch(self, *, tenant_id):
        return self.epoch


async def ok_app(scope, receive, send):
    client = scope.get("client") or ("", 0)
    body = json.dumps({"ok": True, "client_port": client[1]}).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})


async def call(app, scope):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    await app(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], dict(start["headers"]), json.loads(body)


def tls_scope(pem: str, *, port=50000, headers=()):
    return {"type": "http", "method": "POST", "path": "/mcp", "headers": list(headers),
            "client": ("10.0.0.7", port), "server": ("10.0.0.1", 443),
            "extensions": {"tls": {"client_cert_chain": [pem]}}}


def test_x509_svid_parsing_and_rfc8705_thumbprint():
    der, pem = make_svid_certificate()
    assert spiffe_id_from_certificate(der) == PEER
    identity = asgi_tls_peer_identity(tls_scope(pem))
    assert identity.spiffe_id == PEER
    assert identity.cert_thumbprint == certificate_thumbprint(der)
    assert certificate_subject_digest(identity.cert_thumbprint) in identity.subject_digests()
    der2, _ = make_svid_certificate(extra_uris=("spiffe://other.example.org/x",))
    with pytest.raises(ValueError, match="exactly one SPIFFE"):
        spiffe_id_from_certificate(der2)


def test_every_request_on_a_connection_rechecks_revocation_and_revoked_connection_stays_dead():
    _, pem = make_svid_certificate()
    oracle = MemoryOracle()
    guard = RevocationConnectionGuard(ok_app, oracle=oracle, trust_domain_tenants={"agents.example.org": TENANT})

    listener = with_anycorn_connection_state(guard)
    async def run():
        tls = tls_scope(pem)["extensions"]["tls"]

        def scope_on_socket():
            scope = tls_scope(pem)
            scope["extensions"]["tls"] = tls
            return scope

        for _ in range(3):
            assert (await call(listener, scope_on_socket()))[0] == 200
        assert oracle.calls == 3
        revoked_cert = certificate_subject_digest(asgi_tls_peer_identity(scope_on_socket()).cert_thumbprint)
        oracle.revoked.add(revoked_cert)
        status, headers, body = await call(listener, scope_on_socket())
        assert status == 403 and body["reason"] == "connection_revoked"
        assert headers[b"connection"] == b"close"
        _, replacement_pem = make_svid_certificate()
        assert (await call(listener, tls_scope(replacement_pem)))[0] == 200
        assert (await call(listener, scope_on_socket()))[0] == 403
        assert oracle.calls == 5  # same live socket stays dead without another lookup

    asyncio.run(run())
    gc.collect()
    assert not guard.registry.connections


def test_new_revoked_connection_receives_denial_before_transport_close():
    _, pem = make_svid_certificate()
    oracle = MemoryOracle()
    oracle.revoked.add(principal_subject_digest(PEER))
    guard = RevocationConnectionGuard(
        ok_app, oracle=oracle, trust_domain_tenants={"agents.example.org": TENANT}
    )
    events = []
    scope = tls_scope(pem)
    scope["extensions"]["adae.close_connection"] = lambda: events.append("close")

    async def run():
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            events.append(message["type"])

        await guard(scope, receive, send)

    asyncio.run(run())
    assert events == ["http.response.start", "http.response.body", "close"]


def test_revoked_certificate_thumbprint_blocks_the_connection():
    der, pem = make_svid_certificate()
    oracle = MemoryOracle()
    oracle.revoked.add(certificate_subject_digest(certificate_thumbprint(der)))
    guard = RevocationConnectionGuard(ok_app, oracle=oracle, trust_domain_tenants={"agents.example.org": TENANT})
    assert asyncio.run(call(guard, tls_scope(pem)))[0] == 403


def test_missing_identity_unregistered_trust_domain_and_backend_failure_fail_closed():
    _, pem = make_svid_certificate()
    oracle = MemoryOracle()
    guard = RevocationConnectionGuard(ok_app, oracle=oracle, trust_domain_tenants={"other.example.org": TENANT})
    no_tls = {"type": "http", "headers": [], "client": ("1.1.1.1", 1), "server": ("2.2.2.2", 443)}
    assert asyncio.run(call(guard, no_tls))[0] == 401
    assert asyncio.run(call(guard, tls_scope(pem)))[2]["reason"] == "trust_domain_not_registered"
    guard = RevocationConnectionGuard(ok_app, oracle=oracle, trust_domain_tenants={"agents.example.org": TENANT})
    oracle.fail = True
    assert asyncio.run(call(guard, tls_scope(pem, port=1)))[0] == 503


def test_epoch_header_gap_and_staleness_are_rejected():
    _, pem = make_svid_certificate()
    oracle = MemoryOracle()
    clock = {"now": 1_800_000_000}
    guard = RevocationConnectionGuard(ok_app, oracle=oracle, trust_domain_tenants={"agents.example.org": TENANT},
                                      require_epoch_header=True, clock=lambda: clock["now"])

    def header(epoch, observed):
        return [(b"adae-revocation-epoch", f"{epoch}; observed={observed}".encode())]

    async def run():
        assert (await call(guard, tls_scope(pem)))[2]["reason"] == "revocation_epoch_required"
        assert (await call(guard, tls_scope(pem, headers=header(4, clock["now"] - 1))))[0] == 200
        status, _h, body = await call(guard, tls_scope(pem, headers=header(3, clock["now"])))
        assert status == 409 and body["reason"] == "revocation_epoch_gap" and body["current_epoch"] == 4
        assert (await call(guard, tls_scope(pem, headers=header(4, clock["now"] - 6))))[2]["reason"] == "revocation_epoch_stale"
        assert (await call(guard, tls_scope(pem, headers=header(4, clock["now"] + 60))))[2]["reason"] == "revocation_epoch_stale"
        assert (await call(guard, tls_scope(pem, headers=[(b"adae-revocation-epoch", b"junk")])))[2]["reason"] == "revocation_epoch_invalid"

    asyncio.run(run())


def test_pushed_revocation_tears_down_matching_idle_connections():
    _, pem = make_svid_certificate()
    oracle = MemoryOracle()
    registry = ConnectionRegistry()
    closed = []
    guard = RevocationConnectionGuard(ok_app, oracle=oracle, registry=registry,
                                      trust_domain_tenants={"agents.example.org": TENANT})
    scope = tls_scope(pem)
    state = ConnectionState()
    scope["extensions"]["adae.connection_state"] = state
    scope["extensions"]["adae.close_connection"] = lambda: closed.append(state.id)
    assert asyncio.run(call(guard, scope))[0] == 200
    victims = asyncio.run(guard.on_revocation([principal_subject_digest(PEER)]))
    assert victims == [state.id] and closed == victims
    assert asyncio.run(call(guard, scope))[0] == 403
    assert oracle.calls == 1  # the dead connection is refused before any lookup


# --------------------------------------------------------------------------- real server, real keep-alive


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _serve(app, port):
    import uvicorn

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", lifespan="off",
                            timeout_keep_alive=30, http="h11")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.02)
    return server, thread


class PortBoundIdentity:
    """Test stand-in for an mTLS terminator: identity bound to the TCP connection (client port)."""

    def __init__(self):
        self.by_port: dict[int, TransportIdentity] = {}
        self.default: TransportIdentity | None = None

    def __call__(self, scope):
        port = scope["client"][1]
        if port not in self.by_port and self.default is not None:
            self.by_port[port] = TransportIdentity(connection_key(scope), self.default.spiffe_id, self.default.cert_thumbprint)
        return self.by_port.get(port)


def _keepalive_scenario(oracle, revoke):
    identity = PortBoundIdentity()
    der, _ = make_svid_certificate()
    identity.default = TransportIdentity("bootstrap", PEER, certificate_thumbprint(der))
    guard = RevocationConnectionGuard(ok_app, oracle=oracle, identity_resolver=identity,
                                      trust_domain_tenants={"agents.example.org": TENANT})
    port = _free_port()
    server, thread = _serve(guard, port)
    try:
        with requests.Session() as client:
            client.trust_env = False  # never route the loopback test through an env proxy
            url = f"http://127.0.0.1:{port}/mcp"
            first = client.post(url, timeout=10)
            second = client.post(url, timeout=10)
            assert first.status_code == second.status_code == 200
            assert first.json()["client_port"] == second.json()["client_port"]  # same keep-alive socket
            revoke()
            third = client.post(url, timeout=10)
            assert third.status_code == 403
            assert third.json()["reason"] == "connection_revoked"
            assert third.headers["connection"] == "close"
            return first.json()["client_port"]
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def test_revocation_mid_stream_on_a_reused_keepalive_connection_fails_next_request():
    oracle = MemoryOracle()
    _keepalive_scenario(oracle, lambda: oracle.revoked.add(principal_subject_digest(PEER)))
    assert oracle.calls == 3


DSN = os.getenv("ADA_TEST_DATABASE_URL")


@pytest.mark.skipif(not DSN or not os.getenv("ADA_TEST_BASE_DATABASE_URL"), reason="needs PostgreSQL")
def test_keepalive_connection_is_cut_by_a_durable_ledger_revocation():
    from adae_testkit import new_tenant, revoke

    from ada_ledger.connection_guard import LedgerRevocationOracle
    from ada_ledger.postgres import PostgresLedger

    tenant = new_tenant(DSN)

    class TenantOracle(LedgerRevocationOracle):
        async def revoked_subjects(self, *, tenant_id, subject_digests):
            return await super().revoked_subjects(tenant_id=tenant, subject_digests=subject_digests)

        async def current_epoch(self, *, tenant_id):
            return await super().current_epoch(tenant_id=tenant)

    loop = asyncio.new_event_loop()
    ledger = PostgresLedger(DSN, min_size=1, max_size=2)

    class ThreadedOracle:
        """Run ledger calls on a dedicated loop (uvicorn serves on its own thread)."""

        def __init__(self):
            self.inner = TenantOracle(ledger)
            self.calls = 0

        async def revoked_subjects(self, **kwargs):
            self.calls += 1
            return asyncio.run_coroutine_threadsafe(self.inner.revoked_subjects(**kwargs), loop).result(10)

        async def current_epoch(self, **kwargs):
            return asyncio.run_coroutine_threadsafe(self.inner.current_epoch(**kwargs), loop).result(10)

    runner = threading.Thread(target=loop.run_forever, daemon=True)
    runner.start()
    try:
        asyncio.run_coroutine_threadsafe(ledger.open(), loop).result(10)
        oracle = ThreadedOracle()
        _keepalive_scenario(oracle, lambda: asyncio.run_coroutine_threadsafe(
            revoke(ledger, tenant, principal_subject_digest(PEER)), loop).result(10))
        assert oracle.calls == 3
    finally:
        asyncio.run_coroutine_threadsafe(ledger.close(), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        runner.join(timeout=5)


def _bearer(claims):
    import base64 as _b64

    def seg(obj):
        return _b64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return [(b"authorization", f"Bearer {seg({'alg': 'ES256'})}.{seg(claims)}.sig".encode())]


def test_rfc8705_bound_token_and_trust_domain_tenant_are_enforced_at_the_connection():
    der, pem = make_svid_certificate()
    thumb = certificate_thumbprint(der)
    oracle = MemoryOracle()
    guard = RevocationConnectionGuard(ok_app, oracle=oracle, trust_domain_tenants={"agents.example.org": TENANT},
                                      require_certificate_bound_token=True)

    def status(headers, port):
        return asyncio.run(call(guard, tls_scope(pem, port=port, headers=headers)))

    assert status([], 1)[2]["reason"] == "bound_access_token_required"
    assert status(_bearer({"sub": PEER}), 2)[2]["reason"] == "access_token_not_bound_to_certificate"
    assert status(_bearer({"cnf": {"x5t#S256": "C" * 43}}), 3)[2]["reason"] == "access_token_not_bound_to_certificate"
    assert status(_bearer({"cnf": {"x5t#S256": thumb}, "tenant_id": "other"}), 4)[2]["reason"] == "token_tenant_conflicts_with_trust_domain"
    assert status(_bearer({"cnf": {"x5t#S256": thumb}, "tenant_id": TENANT}), 5)[0] == 200
    assert status([(b"authorization", b"Bearer x"), (b"authorization", b"Bearer y")], 6)[2]["reason"] == "ambiguous_authorization_header"


@pytest.mark.asyncio
async def test_custom_close_callback_failure_does_not_interrupt_other_closures():
    _, pem = make_svid_certificate()
    guard = RevocationConnectionGuard(ok_app, oracle=MemoryOracle(),
                                      trust_domain_tenants={"agents.example.org": TENANT})
    scopes = [tls_scope(pem), tls_scope(pem)]
    states = [ConnectionState(), ConnectionState()]
    completed = []

    def broken():
        raise OSError("socket is already gone")

    def close():
        future = asyncio.get_running_loop().create_future()
        asyncio.get_running_loop().call_soon(lambda: (completed.append(True), future.set_result(None)))
        return future

    for scope, state, closer in zip(scopes, states, [broken, close], strict=True):
        scope["extensions"].update({"adae.connection_state": state, "adae.close_connection": closer})
        assert (await call(guard, scope))[0] == 200
    assert await guard.on_revocation([principal_subject_digest(PEER)]) == [state.id for state in states]
    assert completed == [True]
    for scope in scopes:
        assert (await call(guard, scope))[0] == 403
