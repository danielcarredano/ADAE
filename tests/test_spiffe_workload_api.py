from __future__ import annotations

import asyncio
import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import grpc
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ada_ledger._spiffe_proto import workloadapi_pb2, workloadapi_pb2_grpc
from ada_ledger.spiffe_workload_api import (
    SpiffeWorkloadApiClient,
    SpiffeWorkloadApiError,
)

TRUST_DOMAIN = "example.org"
SPIFFE_ID = "spiffe://example.org/ns/prod/agent"
AUDIENCE = "adae-transport"


def _b64uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _key_material(kid: str):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.public_key().public_numbers()
    jwk = {
        "kty": "RSA", "use": "jwt-svid", "kid": kid, "alg": "RS256",
        "n": _b64uint(numbers.n), "e": _b64uint(numbers.e),
    }
    return private, jwk


def _token(private, kid: str, *, audience: str = AUDIENCE) -> str:
    now = datetime.now(UTC).replace(microsecond=0)
    return jwt.encode(
        {
            "sub": SPIFFE_ID,
            "aud": [audience],
            "exp": int((now + timedelta(minutes=3)).timestamp()),
            "iat": int(now.timestamp()),
            "jti": f"jti-{kid}",
        },
        private,
        algorithm="RS256",
        headers={"kid": kid, "typ": "JWT"},
    )


class RotatingWorkloadApi(workloadapi_pb2_grpc.SpiffeWorkloadAPIServicer):
    def __init__(self):
        self.private1, self.jwk1 = _key_material("key-1")
        self.private2, self.jwk2 = _key_material("key-2")
        self.rotate = asyncio.Event()
        self.fetch_requests = []

    @staticmethod
    def _assert_security_header(context):
        assert ("workload.spiffe.io", "true") in {
            (item.key, item.value) for item in context.invocation_metadata()
        }

    async def FetchJWTBundles(self, request, context):
        self._assert_security_header(context)
        yield workloadapi_pb2.JWTBundlesResponse(
            bundles={f"spiffe://{TRUST_DOMAIN}": json.dumps({"keys": [self.jwk1]}).encode()}
        )
        await self.rotate.wait()
        yield workloadapi_pb2.JWTBundlesResponse(
            bundles={f"spiffe://{TRUST_DOMAIN}": json.dumps({"keys": [self.jwk2]}).encode()}
        )

    async def FetchJWTSVID(self, request, context):
        self._assert_security_header(context)
        self.fetch_requests.append((list(request.audience), request.spiffe_id))
        token = _token(self.private2, "key-2", audience=request.audience[0])
        return workloadapi_pb2.JWTSVIDResponse(
            svids=[workloadapi_pb2.JWTSVID(spiffe_id=SPIFFE_ID, svid=token)]
        )


@pytest.mark.asyncio
async def test_workload_api_fetches_jwt_svid_and_replaces_entire_bundle_snapshot(tmp_path: Path):
    service = RotatingWorkloadApi()
    socket_path = tmp_path / "spire-agent.sock"
    server = grpc.aio.server()
    workloadapi_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(service, server)
    assert server.add_insecure_port(f"unix:{socket_path}") != 0
    await server.start()
    client = SpiffeWorkloadApiClient(
        socket_path=socket_path,
        spiffe_id=SPIFFE_ID,
        bundle_max_age_seconds=10,
        rpc_timeout_seconds=3,
        reconnect_min_seconds=0.05,
        reconnect_max_seconds=0.1,
    )
    try:
        await client.start()
        first = client.get_bundle(TRUST_DOMAIN)
        assert [item["kid"] for item in first["keys"]] == ["key-1"]

        service.rotate.set()
        async def has_rotated() -> bool:
            return [item["kid"] for item in client.get_bundle(TRUST_DOMAIN)["keys"]] == ["key-2"]
        for _ in range(100):
            if await has_rotated():
                break
            await asyncio.sleep(0.01)
        else:
            raise AssertionError("Workload API client did not replace its bundle snapshot")

        token, bundle = await client.fetch(audience=AUDIENCE)
        assert [item["kid"] for item in bundle["keys"]] == ["key-2"]
        assert service.fetch_requests == [([AUDIENCE], SPIFFE_ID)]
        from ada_ledger.interop import verify_jwt_svid
        verified = verify_jwt_svid(
            token, trust_domain=TRUST_DOMAIN, bundle=bundle,
            audience=AUDIENCE, leeway_seconds=1,
        )
        assert verified.spiffe_id.value == SPIFFE_ID
        assert verified.key_id == "key-2"
    finally:
        await client.close()
        await server.stop(0)


@pytest.mark.asyncio
async def test_workload_api_bundle_staleness_fails_closed(tmp_path: Path):
    service = RotatingWorkloadApi()
    socket_path = tmp_path / "spire-agent.sock"
    server = grpc.aio.server()
    workloadapi_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(service, server)
    assert server.add_insecure_port(f"unix:{socket_path}") != 0
    await server.start()
    elapsed = [10.0]
    client = SpiffeWorkloadApiClient(
        socket_path=socket_path,
        spiffe_id=SPIFFE_ID,
        bundle_max_age_seconds=1.0,
        rpc_timeout_seconds=3,
        monotonic=lambda: elapsed[0],
    )
    try:
        await client.start()
        assert client.get_bundle(TRUST_DOMAIN)["keys"][0]["kid"] == "key-1"
        elapsed[0] += 2.0
        with pytest.raises(SpiffeWorkloadApiError, match="stale"):
            client.get_bundle(TRUST_DOMAIN)
        with pytest.raises(SpiffeWorkloadApiError, match="stale"):
            await client.fetch(audience=AUDIENCE)
    finally:
        await client.close()
        await server.stop(0)


def test_workload_api_rejects_relative_socket_and_invalid_bounds(tmp_path: Path):
    with pytest.raises(ValueError, match="absolute"):
        SpiffeWorkloadApiClient(socket_path="relative.sock", spiffe_id=SPIFFE_ID)
    with pytest.raises(ValueError, match="bundle_max_age_seconds"):
        SpiffeWorkloadApiClient(
            socket_path=tmp_path / "agent.sock", spiffe_id=SPIFFE_ID, bundle_max_age_seconds=0
        )


def test_workload_api_scoped_jwt_bundle_normalizes_legacy_missing_use_and_rejects_other_use(tmp_path: Path):
    service = RotatingWorkloadApi()
    client = SpiffeWorkloadApiClient(socket_path=tmp_path / "agent.sock", spiffe_id=SPIFFE_ID)
    legacy_jwk = {key: value for key, value in service.jwk1.items() if key != "use"}
    response = workloadapi_pb2.JWTBundlesResponse(
        bundles={f"spiffe://{TRUST_DOMAIN}": json.dumps({"keys": [legacy_jwk]}).encode()}
    )
    client._accept_bundle_snapshot(response)
    assert client.get_bundle(TRUST_DOMAIN)["keys"][0]["use"] == "jwt-svid"
    legacy_jwk["use"] = "x509-svid"
    invalid = workloadapi_pb2.JWTBundlesResponse(
        bundles={f"spiffe://{TRUST_DOMAIN}": json.dumps({"keys": [legacy_jwk]}).encode()}
    )
    with pytest.raises(SpiffeWorkloadApiError, match="another SVID type"):
        client._accept_bundle_snapshot(invalid)
