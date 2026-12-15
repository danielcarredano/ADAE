from __future__ import annotations

import asyncio
import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ada_ledger.host import ManagedRuntimeASGI
from ada_ledger.host_runtime import (
    FileSpiffeJwtSvidSource,
    HostIntegrationError,
    ProductionHostConfig,
    RefreshingSpiffeJwtSvidProvider,
    create_production_runtime,
)
from ada_ledger.interop import (
    InteropCredentialError,
    VerifiedSpiffeJwtSvid,
    parse_spiffe_id,
)
from ada_ledger.signing import LocalEd25519Signer

TRUST_DOMAIN = "example.org"
SPIFFE_ID = "spiffe://example.org/ns/production/sa/adae-gateway"
AUDIENCE = "adae://execution-gateway"


def make_test_receipt_signer():
    return LocalEd25519Signer.generate("test-host-receipt-key")


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class SvidIssuer:
    def __init__(self):
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = self.private.public_key().public_numbers()
        self.bundle = {"keys": [{
            "kty": "RSA", "n": b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
            "e": b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
            "kid": "spiffe-key-1", "alg": "RS256", "use": "jwt-svid", "key_ops": ["verify"],
        }]}
        self.sequence = 0

    def issue(self, *, subject: str = SPIFFE_ID, audience: str = AUDIENCE) -> str:
        self.sequence += 1
        now = datetime.now(UTC)
        return jwt.encode(
            {"sub": subject, "aud": audience, "iat": int(now.timestamp()),
             "exp": int((now + timedelta(minutes=2)).timestamp()), "jti": f"svid-{self.sequence}"},
            self.private, algorithm="RS256", headers={"kid": "spiffe-key-1", "typ": "JWT"},
        )


class RotatingSource:
    def __init__(self, issuer: SvidIssuer, *, subject: str = SPIFFE_ID):
        self.issuer = issuer
        self.subject = subject
        self.calls = 0

    async def fetch(self, *, audience: str):
        self.calls += 1
        return self.issuer.issue(subject=self.subject, audience=audience), self.issuer.bundle


class FixedAudienceSource(RotatingSource):
    async def fetch(self, *, audience: str):
        self.calls += 1
        return self.issuer.issue(subject=self.subject, audience=AUDIENCE), self.issuer.bundle


@pytest.mark.asyncio
async def test_svid_provider_fetches_and_verifies_fresh_identity_every_time():
    issuer = SvidIssuer()
    source = RotatingSource(issuer)
    provider = RefreshingSpiffeJwtSvidProvider(
        source=source, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID, audience=AUDIENCE,
    )
    first = await provider.get_verified_svid()
    second = await provider.get_verified_svid()
    assert first.spiffe_id.value == second.spiffe_id.value == SPIFFE_ID
    assert first.jwt_id == "svid-1"
    assert second.jwt_id == "svid-2"
    assert source.calls == 2


@pytest.mark.asyncio
async def test_svid_provider_rejects_wrong_spiffe_subject_and_wrong_audience():
    issuer = SvidIssuer()
    wrong_subject = RefreshingSpiffeJwtSvidProvider(
        source=RotatingSource(issuer, subject="spiffe://example.org/ns/staging/sa/other"),
        trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID, audience=AUDIENCE,
    )
    with pytest.raises(HostIntegrationError):
        await wrong_subject.get_verified_svid()
    wrong_audience = RefreshingSpiffeJwtSvidProvider(
        source=FixedAudienceSource(issuer), trust_domain=TRUST_DOMAIN,
        expected_spiffe_id=SPIFFE_ID, audience="adae://wrong-audience",
    )
    with pytest.raises(InteropCredentialError):
        await wrong_audience.get_verified_svid()




def test_production_host_config_preserves_legacy_positional_argument_order():
    config = ProductionHostConfig(
        "postgresql://postgres:postgres@localhost:5432/adae_test?sslmode=disable",
        "http://localhost:9000/issuer",
        "http://localhost:9000/jwks",
        "http://localhost:8765/mcp",
        "http://localhost:9000/issuer",
        TRUST_DOMAIN,
        SPIFFE_ID,
        AUDIENCE,
        None,
        None,
        None,
        None,
        None,
        None,
        False,
        "organization_id",
        "azp",
        "scp",
        ("RS256",),
        1,
        10,
        3,
        False,
        True,
        require_argument_constraints=True,
    )

    assert config.tenant_claim == "organization_id"
    assert config.client_id_claim == "azp"
    assert config.scope_claim == "scp"
    assert config.require_cross_layer_binding is False
    assert config.require_argument_constraints is True
    config.validate()


def test_file_svid_source_requires_private_regular_token_file(tmp_path: Path):
    token_path = tmp_path / "svid.jwt"
    bundle_path = tmp_path / "bundle.json"
    token_path.write_text("abc.def.ghi", encoding="ascii")
    token_path.chmod(0o644)
    bundle_path.write_text(json.dumps({"keys": []}), encoding="utf-8")
    source = FileSpiffeJwtSvidSource(token_path=token_path, bundle_path=bundle_path)
    with pytest.raises(HostIntegrationError, match="group/world accessible"):
        source._read_regular_file(token_path, maximum_bytes=16 * 1024, secret=True)
    token_path.chmod(0o400)
    assert source._read_regular_file(token_path, maximum_bytes=16 * 1024, secret=True) == b"abc.def.ghi"


def local_config(**overrides) -> ProductionHostConfig:
    values = {
        "database_url": "postgresql://postgres:postgres@localhost:5432/adae_test?sslmode=disable",
        "oidc_issuer_url": "http://localhost:9000/issuer",
        "oidc_jwks_url": "http://localhost:9000/jwks",
        "resource_server_url": "http://localhost:8765/mcp",
        "authorization_server_url": "http://localhost:9000/issuer",
        "executor_trust_domain": TRUST_DOMAIN,
        "executor_spiffe_id": SPIFFE_ID,
        "executor_svid_audience": AUDIENCE,
        "require_database_tls": False,
        "allow_insecure_localhost": True,
    }
    values.update(overrides)
    return ProductionHostConfig(**values)


def test_host_config_allows_only_explicit_local_insecure_settings():
    local_config().validate()
    with pytest.raises(HostIntegrationError, match="sslmode=verify-full"):
        local_config(require_database_tls=True).validate()
    with pytest.raises(HostIntegrationError, match="HTTPS"):
        local_config(allow_insecure_localhost=False, require_database_tls=True, database_url="postgresql://postgres:postgres@localhost:5432/adae_test?sslmode=verify-full").validate()
    with pytest.raises(HostIntegrationError, match="SPIFFE ID"):
        local_config(executor_spiffe_id="spiffe://elsewhere.org/service/adae").validate()


def test_oidc_http_requires_explicit_loopback_mode():
    from ada_ledger.oidc import OidcJwksTokenVerifier

    urls = {
        "issuer": "http://localhost:9000/issuer",
        "jwks_url": "http://127.0.0.1:9000/jwks",
        "audience": "http://[::1]:8765/mcp",
    }
    with pytest.raises(ValueError, match="HTTPS"):
        OidcJwksTokenVerifier(**urls)
    OidcJwksTokenVerifier(**urls, allow_insecure_localhost=True)
    for field in urls:
        with pytest.raises(ValueError, match="HTTPS"):
            OidcJwksTokenVerifier(
                **{**urls, field: "http://id.example.org/"}, allow_insecure_localhost=True,
            )


def test_environment_config_requires_core_host_settings_and_hides_database_url():
    env = {
        "ADAE_DATABASE_URL": "postgresql://user:password@db.example.net/adae?sslmode=verify-full",
        "ADAE_OIDC_ISSUER_URL": "https://id.example.net/",
        "ADAE_OIDC_JWKS_URL": "https://id.example.net/jwks",
        "ADAE_RESOURCE_SERVER_URL": "https://adae.example.net/mcp",
        "ADAE_EXECUTOR_TRUST_DOMAIN": TRUST_DOMAIN,
        "ADAE_EXECUTOR_SPIFFE_ID": SPIFFE_ID,
        "ADAE_EXECUTOR_SVID_AUDIENCE": AUDIENCE,
    }
    config = ProductionHostConfig.from_env(env)
    assert config.db_pool_min == 2
    assert config.require_argument_constraints is False
    assert "password" not in repr(config)
    enabled_config = ProductionHostConfig.from_env({**env, "ADAE_REQUIRE_ARGUMENT_CONSTRAINTS": "true"})
    assert enabled_config.require_argument_constraints is True
    with pytest.raises(HostIntegrationError, match="ADAE_REQUIRE_ARGUMENT_CONSTRAINTS must be true or false"):
        ProductionHostConfig.from_env({**env, "ADAE_REQUIRE_ARGUMENT_CONSTRAINTS": "sometimes"})
    with pytest.raises(HostIntegrationError, match="missing required"):
        ProductionHostConfig.from_env({})


class FakeAttestation:
    async def peer(self, principal):
        raise RuntimeError("no request context")

    async def acceptance(self, tenant_id, digest):
        raise RuntimeError("no tenant context")



class FakeLedger:
    def __init__(self, *_args, **_kwargs):
        self.opened = False
        self.closed = False
        self.init_args = _args
        self.init_kwargs = _kwargs

    async def open(self):
        self.opened = True

    async def close(self):
        self.closed = True

    async def assert_runtime_schema_ready(self, *, require_tls=True):
        assert require_tls is False
        return {"postgres_version_num": 170000, "tls_active": False}

    async def health_check(self):
        return True

    async def transport_observer_nonce_rpc_ready(self):
        return True

    async def get_principal_policy(self, **_kwargs): pass
    async def resolve_delegation_root_keys(self, **_kwargs): pass
    async def get_effective_revoked_subjects(self, **_kwargs): pass
    async def get_revocation_freshness(self, **_kwargs): pass
    async def get_active_revocation_consumer_keys(self, **_kwargs): pass
    async def consume_authorized_action(self, **_kwargs): pass
    async def claim_action_execution(self, **_kwargs): pass
    async def complete_action_execution(self, **_kwargs): pass


class FakeSvidProvider:
    async def get_verified_svid(self):
        return VerifiedSpiffeJwtSvid(
            spiffe_id=parse_spiffe_id(SPIFFE_ID), audience=(AUDIENCE,),
            expires_at=datetime.now(UTC) + timedelta(minutes=2),
            key_id="test-key", algorithm="EdDSA", jwt_id="test-svid", claims={},
        )


class FakeAdapter:
    action_name = "example.apply"
    audiences = frozenset({"adae://example/action"})

    async def execute(self, **_kwargs):
        return {"simulated": True}


class FakeVerifier:
    async def verify_token(self, _token):
        return None


@pytest.mark.asyncio
async def test_runtime_fails_closed_when_receipt_signer_is_missing():
    ledger_instances = []

    class TrackingLedger(FakeLedger):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            ledger_instances.append(self)

    with pytest.raises(HostIntegrationError, match="durable Ed25519 receipt signer"):
        await create_production_runtime(
        attestation=FakeAttestation(),
            config=local_config(require_argument_constraints=True), svid_provider=FakeSvidProvider(), adapters=[FakeAdapter()],
            token_verifier=FakeVerifier(), ledger_factory=TrackingLedger,
        )
    assert ledger_instances == []


@pytest.mark.asyncio
async def test_runtime_composes_host_and_closes_ledger_after_success():
    async def database_password_provider():
        return "short-lived-database-token"

    runtime = await create_production_runtime(
        attestation=FakeAttestation(),
        config=local_config(require_argument_constraints=True), svid_provider=FakeSvidProvider(), adapters=[FakeAdapter()],
        database_password_provider=database_password_provider,
        receipt_signer=make_test_receipt_signer(), ledger_factory=FakeLedger,
    )
    assert runtime.schema_report["postgres_version_num"] == 170000
    assert runtime.ledger.init_kwargs["password_provider"] is database_password_provider
    assert runtime.authorization_backend.consumer_id == SPIFFE_ID
    assert runtime.authorization_backend.require_argument_constraints is True
    assert runtime.execution_gateway.executor_id == SPIFFE_ID
    assert runtime.app is runtime.app
    await runtime.close()
    assert runtime.ledger.closed


@pytest.mark.asyncio
async def test_runtime_rejects_local_reference_adapters_and_closes_ledger_on_failure():
    from ada_ledger.execution import PaymentReferenceExecutor

    ledger_instances = []
    class TrackingLedger(FakeLedger):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            ledger_instances.append(self)

    with pytest.raises(HostIntegrationError, match="reference simulators"):
        await create_production_runtime(
        attestation=FakeAttestation(),
            config=local_config(), svid_provider=FakeSvidProvider(), adapters=[PaymentReferenceExecutor()],
            token_verifier=FakeVerifier(), receipt_signer=make_test_receipt_signer(), ledger_factory=TrackingLedger,
        )
    assert not ledger_instances

    class BrokenProvider:
        async def get_verified_svid(self):
            raise RuntimeError("identity source unavailable")

    with pytest.raises(RuntimeError, match="identity source unavailable"):
        await create_production_runtime(
        attestation=FakeAttestation(),
            config=local_config(), svid_provider=BrokenProvider(), adapters=[FakeAdapter()],
            token_verifier=FakeVerifier(), receipt_signer=make_test_receipt_signer(), ledger_factory=TrackingLedger,
        )
    assert ledger_instances[0].closed


def test_host_config_accepts_validated_supabase_database_url():
    env = {
        "SUPABASE_DB_URL": "postgresql://postgres:secret@db.abcdefghijklmnopqrst.supabase.co:5432/postgres?sslmode=verify-full",
        "ADAE_OIDC_ISSUER_URL": "https://id.example.net/",
        "ADAE_OIDC_JWKS_URL": "https://id.example.net/jwks",
        "ADAE_RESOURCE_SERVER_URL": "https://adae.example.net/mcp",
        "ADAE_EXECUTOR_TRUST_DOMAIN": TRUST_DOMAIN,
        "ADAE_EXECUTOR_SPIFFE_ID": SPIFFE_ID,
        "ADAE_EXECUTOR_SVID_AUDIENCE": AUDIENCE,
    }
    config = ProductionHostConfig.from_env(env)
    assert config.database_url == env["SUPABASE_DB_URL"]
    assert "secret" not in repr(config)


def test_host_config_rejects_supabase_transaction_pooler():
    env = {
        "SUPABASE_DB_URL": "postgresql://postgres:secret@aws-0-us-west-1.pooler.supabase.com:6543/postgres?sslmode=verify-full",
        "ADAE_OIDC_ISSUER_URL": "https://id.example.net/",
        "ADAE_OIDC_JWKS_URL": "https://id.example.net/jwks",
        "ADAE_RESOURCE_SERVER_URL": "https://adae.example.net/mcp",
        "ADAE_EXECUTOR_TRUST_DOMAIN": TRUST_DOMAIN,
        "ADAE_EXECUTOR_SPIFFE_ID": SPIFFE_ID,
        "ADAE_EXECUTOR_SVID_AUDIENCE": AUDIENCE,
    }
    with pytest.raises(ValueError, match="session-pooler port 5432"):
        ProductionHostConfig.from_env(env)


@pytest.mark.asyncio
async def test_managed_host_forwards_real_mcp_lifespan_and_closes_database_pool():
    runtime = await create_production_runtime(
        attestation=FakeAttestation(),
        config=local_config(), svid_provider=FakeSvidProvider(), adapters=[FakeAdapter()],
        token_verifier=FakeVerifier(), receipt_signer=make_test_receipt_signer(), ledger_factory=FakeLedger,
    )
    app = ManagedRuntimeASGI(lambda: runtime)
    incoming = asyncio.Queue()
    outgoing = asyncio.Queue()

    async def receive():
        return await incoming.get()

    async def send(message):
        await outgoing.put(message)

    serving = asyncio.create_task(app({"type": "lifespan"}, receive, send))
    await incoming.put({"type": "lifespan.startup"})
    startup = await asyncio.wait_for(outgoing.get(), timeout=5)
    assert startup["type"] == "lifespan.startup.complete"
    await incoming.put({"type": "lifespan.shutdown"})
    shutdown = await asyncio.wait_for(outgoing.get(), timeout=5)
    assert shutdown["type"] == "lifespan.shutdown.complete"
    await serving
    assert runtime.ledger.closed is True



def test_cross_layer_production_config_requires_workload_api_and_policy_files():
    config = local_config()
    config = __import__("dataclasses").replace(
        config,
        require_cross_layer_binding=True,
        spire_workload_api_socket="/run/spire/agent.sock",
        transport_trust_domain=TRUST_DOMAIN,
        transport_svid_audience="adae-gateway",
        cross_layer_root_keys_file="/run/adae/root-keys.json",
        cross_layer_policy_file="/run/adae/relay-policy.json",
    )
    config.validate()

    missing = __import__("dataclasses").replace(
        config,
        cross_layer_policy_file=None,
    )
    with pytest.raises(HostIntegrationError, match="ADAE_CROSS_LAYER_POLICY_FILE"):
        missing.validate()


def test_cross_layer_config_rejects_workload_api_socket_from_different_trust_domain():
    config = local_config()
    config = __import__("dataclasses").replace(
        config,
        require_cross_layer_binding=True,
        spire_workload_api_socket="/run/spire/agent.sock",
        transport_trust_domain="other.example",
        transport_svid_audience="adae-gateway",
        cross_layer_root_keys_file="/run/adae/root-keys.json",
        cross_layer_policy_file="/run/adae/relay-policy.json",
    )
    with pytest.raises(HostIntegrationError, match="trust domains must match"):
        config.validate()


def test_optional_x509_workload_identity_requires_socket_and_valid_service_id():
    import dataclasses

    with pytest.raises(HostIntegrationError, match="requires ADAE_SPIFFE_WORKLOAD_API_SOCKET"):
        dataclasses.replace(local_config(), transport_x509_svid_id=SPIFFE_ID).validate()
    valid = dataclasses.replace(
        local_config(),
        spire_workload_api_socket="/run/spire/agent.sock",
        transport_x509_svid_id=SPIFFE_ID,
        transport_trust_domain=TRUST_DOMAIN,
    )
    valid.validate()
    with pytest.raises(HostIntegrationError, match="absolute Unix socket path"):
        dataclasses.replace(
            local_config(), spire_workload_api_socket="relative.sock",
            transport_x509_svid_id=SPIFFE_ID,
        ).validate()
    with pytest.raises(HostIntegrationError, match="workload path"):
        dataclasses.replace(
            local_config(), spire_workload_api_socket="/run/spire/agent.sock",
            transport_x509_svid_id="spiffe://example.org",
        ).validate()


@pytest.mark.asyncio
async def test_production_runtime_owns_and_closes_optional_x509_workload_client():
    class FakeX509WorkloadClient:
        def __init__(self):
            self.started = False
            self.closed = False
            self.bundle_domains = []

        async def start(self):
            self.started = True

        def get_bundle(self, trust_domain):
            self.bundle_domains.append(trust_domain)
            return {"domain": trust_domain}

        def get_svid(self):
            return object()

        async def close(self):
            self.closed = True

    class FakeJwtWorkloadClient:
        async def start(self):
            return None

        async def close(self):
            return None

        async def fetch(self, *, audience):
            raise AssertionError("injected SVID provider should own JWT fetching")

    x509_client = FakeX509WorkloadClient()
    runtime = await create_production_runtime(
        attestation=FakeAttestation(),
        config=local_config(
            spire_workload_api_socket="/run/spire/agent.sock",
            transport_x509_svid_id=SPIFFE_ID,
            transport_trust_domain=TRUST_DOMAIN,
        ),
        svid_provider=FakeSvidProvider(),
        adapters=[FakeAdapter()],
        token_verifier=FakeVerifier(),
        workload_api_client=FakeJwtWorkloadClient(),
        x509_workload_api_client=x509_client,
        receipt_signer=make_test_receipt_signer(), ledger_factory=FakeLedger,
    )
    assert x509_client.started is True
    assert x509_client.bundle_domains == [TRUST_DOMAIN]
    assert runtime.x509_workload_api_client is x509_client
    await runtime.close()
    assert x509_client.closed is True
    assert runtime.ledger.closed is True


@pytest.mark.asyncio
async def test_managed_host_fails_startup_when_observer_nonce_rpc_is_not_deployed_or_executable():
    class UnreadyNonceLedger(FakeLedger):
        async def transport_observer_nonce_rpc_ready(self):
            return False

    class PersistentReplayVerifier:
        requires_persistent_replay = True

    runtime = await create_production_runtime(
        attestation=FakeAttestation(),
        config=local_config(),
        svid_provider=FakeSvidProvider(),
        adapters=[FakeAdapter()],
        token_verifier=FakeVerifier(),
        receipt_signer=make_test_receipt_signer(),
        ledger_factory=UnreadyNonceLedger,
    )
    app = ManagedRuntimeASGI(
        lambda: runtime,
        pq_tls_observation_verifier=PersistentReplayVerifier(),
    )
    incoming = asyncio.Queue()
    outgoing = asyncio.Queue()

    async def receive():
        return await incoming.get()

    async def send(message):
        await outgoing.put(message)

    serving = asyncio.create_task(app({"type": "lifespan"}, receive, send))
    await incoming.put({"type": "lifespan.startup"})
    startup = await asyncio.wait_for(outgoing.get(), timeout=5)
    assert startup["type"] == "lifespan.startup.failed"
    assert "HostStartupError" in startup["message"]
    assert runtime.ledger.closed is True
    await serving
