from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import grpc
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ada_ledger._spiffe_proto import workloadapi_pb2, workloadapi_pb2_grpc
from ada_ledger.spiffe_x509_workload_api import (
    SpiffeX509WorkloadApiClient,
    SpiffeX509WorkloadApiError,
)

TRUST_DOMAIN = "example.org"
SPIFFE_ID = "spiffe://example.org/ns/production/sa/adae-gateway"


def _name(value: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def _pki(serial: int):
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = _name(f"ADAE test CA {serial}")
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(serial + 10000)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(_name(f"ADAE workload {serial}"))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(hours=3))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(SPIFFE_ID)]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    private_key_der = leaf_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    chain_der = leaf_cert.public_bytes(serialization.Encoding.DER) + ca_cert.public_bytes(serialization.Encoding.DER)
    bundle_der = ca_cert.public_bytes(serialization.Encoding.DER)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - timedelta(minutes=1))
        .next_update(now + timedelta(hours=1))
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(now - timedelta(seconds=10))
            .build()
        )
        .sign(ca_key, hashes.SHA256())
    )
    return {
        "ca": ca_cert,
        "leaf": leaf_cert,
        "key": leaf_key,
        "chain_der": chain_der,
        "key_der": private_key_der,
        "bundle_der": bundle_der,
        "crl_der": crl.public_bytes(serialization.Encoding.DER),
    }


class X509WorkloadApi(workloadapi_pb2_grpc.SpiffeWorkloadAPIServicer):
    def __init__(self):
        self.pki1 = _pki(1101)
        self.pki2 = _pki(2202)
        self.rotate = asyncio.Event()
        self.redact = asyncio.Event()
        self.deny_bundles = asyncio.Event()
        self.deny_svid = asyncio.Event()
        self.requests = 0

    def _bundle_response(self, pki, *, crls=True, foreign=False):
        bundles = {f"spiffe://{TRUST_DOMAIN}": pki["bundle_der"]}
        if foreign:
            bundles["spiffe://foreign.example"] = pki["bundle_der"]
        return workloadapi_pb2.X509BundlesResponse(
            bundles=bundles,
            crl=[pki["crl_der"]] if crls else [],
        )

    def _svid_response(self, pki, *, crls=True):
        return workloadapi_pb2.X509SVIDResponse(
            svids=[workloadapi_pb2.X509SVID(
                spiffe_id=SPIFFE_ID,
                x509_svid=pki["chain_der"],
                x509_svid_key=pki["key_der"],
                bundle=pki["bundle_der"],
                hint="default",
            )],
            crl=[pki["crl_der"]] if crls else [],
        )

    @staticmethod
    def _assert_security_header(context):
        assert ("workload.spiffe.io", "true") in {
            (item.key, item.value) for item in context.invocation_metadata()
        }

    async def FetchX509Bundles(self, request, context):
        self._assert_security_header(context)
        yield self._bundle_response(self.pki1, crls=True, foreign=True)
        await self.rotate.wait()
        if self.deny_bundles.is_set():
            await context.abort(grpc.StatusCode.PERMISSION_DENIED, "X.509 bundles redacted")
        # This is a complete snapshot: it removes both the foreign domain and CRL.
        yield self._bundle_response(self.pki2, crls=False, foreign=False)

    async def FetchX509SVID(self, request, context):
        self._assert_security_header(context)
        yield self._svid_response(self.pki1)
        await self.rotate.wait()
        if self.deny_svid.is_set():
            await context.abort(grpc.StatusCode.PERMISSION_DENIED, "X.509 SVIDs redacted")
        if self.redact.is_set():
            yield workloadapi_pb2.X509SVIDResponse()
        else:
            yield self._svid_response(self.pki2, crls=False)


async def _wait_for(predicate, *, message: str):
    for _ in range(200):
        try:
            if predicate():
                return
        except SpiffeX509WorkloadApiError:
            pass
        await asyncio.sleep(0.01)
    raise AssertionError(message)


@pytest.mark.asyncio
async def test_workload_api_streams_and_rotates_x509_svid_bundle_and_crl_snapshots(tmp_path: Path):
    service = X509WorkloadApi()
    socket_path = tmp_path / "spire-agent.sock"
    server = grpc.aio.server()
    workloadapi_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(service, server)
    assert server.add_insecure_port(f"unix:{socket_path}") != 0
    await server.start()
    client = SpiffeX509WorkloadApiClient(
        socket_path=socket_path,
        spiffe_id=SPIFFE_ID,
        bundle_max_age_seconds=2,
        rpc_timeout_seconds=3,
        reconnect_min_seconds=0.05,
        reconnect_max_seconds=0.1,
    )
    try:
        await client.start()
        first_bundle = client.get_bundle(TRUST_DOMAIN)
        first_svid = client.get_svid()
        assert first_bundle.generation == 1
        assert first_svid.certificate_chain[0].serial_number == 1101
        assert len(first_svid.private_key_pem()) > 100
        assert "spiffe://foreign.example" in first_bundle.bundles
        assert client.check_revocation(service.pki1["leaf"], issuer_chain=(service.pki1["ca"],), require_crl=True)

        service.rotate.set()
        await _wait_for(
            lambda: client.get_svid().certificate_chain[0].serial_number == 2202
            and "spiffe://foreign.example" not in client.get_bundle(TRUST_DOMAIN).bundles
            and not client.get_bundle(TRUST_DOMAIN).crls,
            message="X.509 Workload API client did not replace its complete snapshots",
        )
        second_bundle = client.get_bundle(TRUST_DOMAIN)
        second_svid = client.get_svid()
        assert second_bundle.generation >= 2
        assert second_svid.generation >= 2
        assert second_svid.certificate_chain[0].serial_number == 2202
        assert client.get_crls() == ()
        # The independent complete snapshots must agree. Never choose the
        # newest receive timestamp to mask a conflicting stale CRL stream.
        client._svid = replace(second_svid, crls=first_bundle.crls)
        with pytest.raises(SpiffeX509WorkloadApiError, match="disagree"):
            client.get_crls()
        client._svid = second_svid
        with pytest.raises(SpiffeX509WorkloadApiError, match="no current CRL"):
            client.check_revocation(service.pki2["leaf"], issuer_chain=(service.pki2["ca"],), require_crl=True)
    finally:
        await client.close()
        await server.stop(0)


@pytest.mark.asyncio
async def test_workload_api_redacted_svid_is_removed_immediately(tmp_path: Path):
    service = X509WorkloadApi()
    socket_path = tmp_path / "spire-agent.sock"
    server = grpc.aio.server()
    workloadapi_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(service, server)
    server.add_insecure_port(f"unix:{socket_path}")
    await server.start()
    client = SpiffeX509WorkloadApiClient(
        socket_path=socket_path, spiffe_id=SPIFFE_ID, rpc_timeout_seconds=3,
        reconnect_min_seconds=0.05, reconnect_max_seconds=0.1,
    )
    try:
        await client.start()
        assert client.get_svid().certificate_chain[0].serial_number == 1101
        service.redact.set()
        service.rotate.set()
        await _wait_for(
            lambda: _svid_is_removed(client),
            message="redacted X.509-SVID was not removed from the local identity snapshot",
        )
        with pytest.raises(SpiffeX509WorkloadApiError, match="not currently authorized"):
            client.get_svid()
    finally:
        await client.close()
        await server.stop(0)


def _svid_is_removed(client: SpiffeX509WorkloadApiClient) -> bool:
    try:
        client.get_svid()
    except SpiffeX509WorkloadApiError as exc:
        return "not currently authorized" in str(exc)
    return False


@pytest.mark.asyncio
async def test_workload_api_stream_disconnect_expires_last_snapshot(tmp_path: Path):
    service = X509WorkloadApi()
    socket_path = tmp_path / "spire-agent.sock"
    server = grpc.aio.server()
    workloadapi_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(service, server)
    server.add_insecure_port(f"unix:{socket_path}")
    await server.start()
    elapsed = [100.0]
    client = SpiffeX509WorkloadApiClient(
        socket_path=socket_path, spiffe_id=SPIFFE_ID, bundle_max_age_seconds=1,
        rpc_timeout_seconds=3, reconnect_min_seconds=0.05, reconnect_max_seconds=0.1,
        monotonic=lambda: elapsed[0],
    )
    try:
        await client.start()
        assert client.get_bundle(TRUST_DOMAIN).generation == 1
        await server.stop(0)
        await asyncio.sleep(0.1)
        # The last good full snapshot remains usable only during the bounded
        # reconnect grace window; it is not silently retained indefinitely.
        assert client.get_bundle(TRUST_DOMAIN).generation == 1
        assert client.get_svid().spiffe_id == SPIFFE_ID
        elapsed[0] += 2
        with pytest.raises(SpiffeX509WorkloadApiError, match="stream is unavailable"):
            client.get_bundle(TRUST_DOMAIN)
        with pytest.raises(SpiffeX509WorkloadApiError, match="stream is unavailable"):
            client.get_svid()
    finally:
        await client.close()


def test_workload_api_rejects_der_private_key_mismatch_and_bad_bundle_map(tmp_path: Path):
    from ada_ledger._spiffe_proto import workloadapi_pb2

    pki = _pki(3303)
    client = SpiffeX509WorkloadApiClient(socket_path=tmp_path / "agent.sock", spiffe_id=SPIFFE_ID)
    bad = workloadapi_pb2.X509SVIDResponse(
        svids=[workloadapi_pb2.X509SVID(
            spiffe_id=SPIFFE_ID, x509_svid=pki["chain_der"],
            x509_svid_key=_pki(4404)["key_der"], bundle=pki["bundle_der"],
        )]
    )
    with pytest.raises(SpiffeX509WorkloadApiError, match="private key does not match"):
        client._accept_svid_snapshot(bad)
    wrong_domain = workloadapi_pb2.X509BundlesResponse(
        bundles={"spiffe://example.org/ns/not-a-domain": pki["bundle_der"]}
    )
    with pytest.raises(SpiffeX509WorkloadApiError, match="trust domain"):
        client._accept_bundle_snapshot(wrong_domain)


def test_workload_api_rejects_a_valid_key_pair_signed_by_an_untrusted_ca(tmp_path: Path):
    from ada_ledger._spiffe_proto import workloadapi_pb2

    trusted = _pki(5505)
    untrusted = _pki(6606)
    client = SpiffeX509WorkloadApiClient(socket_path=tmp_path / "agent.sock", spiffe_id=SPIFFE_ID)
    response = workloadapi_pb2.X509SVIDResponse(
        svids=[workloadapi_pb2.X509SVID(
            spiffe_id=SPIFFE_ID, x509_svid=untrusted["chain_der"],
            x509_svid_key=untrusted["key_der"], bundle=trusted["bundle_der"],
        )]
    )
    with pytest.raises(SpiffeX509WorkloadApiError, match="chain or leaf certificate"):
        client._accept_svid_snapshot(response)


@pytest.mark.asyncio
async def test_permission_denied_immediately_erases_previous_x509_bundle_and_svid(tmp_path: Path):
    service = X509WorkloadApi()
    socket_path = tmp_path / "spire-agent.sock"
    server = grpc.aio.server()
    workloadapi_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(service, server)
    server.add_insecure_port(f"unix:{socket_path}")
    await server.start()
    client = SpiffeX509WorkloadApiClient(
        socket_path=socket_path, spiffe_id=SPIFFE_ID, rpc_timeout_seconds=3,
        reconnect_min_seconds=0.05, reconnect_max_seconds=0.1,
    )
    try:
        await client.start()
        assert client.get_svid().certificate_chain[0].serial_number == 1101
        assert client.get_bundle(TRUST_DOMAIN).generation == 1
        service.deny_bundles.set()
        service.deny_svid.set()
        service.rotate.set()
        for _ in range(200):
            bundle_removed = client._snapshot is None
            svid_removed = client._svid is None
            if bundle_removed and svid_removed:
                break
            await asyncio.sleep(0.01)
        else:
            raise AssertionError("PermissionDenied did not immediately erase previously authorized identity material")
        with pytest.raises(SpiffeX509WorkloadApiError, match="has not been initialized"):
            client.get_bundle(TRUST_DOMAIN)
        with pytest.raises(SpiffeX509WorkloadApiError, match="not currently authorized"):
            client.get_svid()
    finally:
        await client.close()
        await server.stop(0)
