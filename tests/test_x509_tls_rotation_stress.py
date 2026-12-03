from __future__ import annotations

import asyncio
import ssl

import pytest
import test_x509_tls_rotation as tls_tests
from cryptography import x509
from cryptography.hazmat.primitives import serialization


@pytest.mark.asyncio
async def test_concurrent_mtls_traffic_remains_consistent_during_live_svid_rotation():
    ca_key, ca = tls_tests._build_ca(8001)
    peer_key, peer_cert = tls_tests._issue_leaf(
        ca_key, ca, serial=8101, spiffe_id=tls_tests.PEER_ID
    )
    server_key, server_cert = tls_tests._issue_leaf(
        ca_key, ca, serial=8201, spiffe_id=tls_tests.SERVER_ID, dns="localhost"
    )
    client = tls_tests.FakeWorkloadClient(
        ca_key=ca_key, ca_cert=ca, server_key=server_key, server_cert=server_cert
    )
    rotation = tls_tests.ReloadableSpiffeTlsContext(
        trust_domain=tls_tests.TRUST_DOMAIN,
        server_spiffe_id=tls_tests.SERVER_ID,
        server_name="localhost",
        allowed_peer_spiffe_ids=(tls_tests.PEER_ID,),
        poll_interval_seconds=0.05,
    )
    await rotation.start(client)
    router = rotation.create_router_context()
    observed_serials: list[int] = []

    async def handle(reader, writer):
        try:
            await reader.readline()
            ssl_object = writer.get_extra_info("ssl_object")
            peer_der = ssl_object.getpeercert(binary_form=True)
            peer_pem = x509.load_der_x509_certificate(peer_der).public_bytes(
                serialization.Encoding.PEM
            ).decode("ascii")
            verified_peer = rotation.peer_verifier.verify_asgi_tls_scope({
                "type": "http",
                "extensions": {
                    "tls": {
                        "spec_version": "0.3",
                        "client_cert_chain": [peer_pem],
                    }
                },
            })
            writer.write((verified_peer.spiffe_id.value + "\\n").encode("ascii"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=router)
    port = server.sockets[0].getsockname()[1]
    peer_context = tls_tests._peer_context(ca, peer_key=peer_key, peer_cert=peer_cert)
    allowed_serials = {8201}

    async def rotate_identity():
        for generation in range(2, 10):
            new_key, new_cert = tls_tests._issue_leaf(
                ca_key,
                ca,
                serial=8200 + generation,
                spiffe_id=tls_tests.SERVER_ID,
                dns="localhost",
            )
            client.set_identity(
                ca_key=ca_key,
                ca_cert=ca,
                server_key=new_key,
                server_cert=new_cert,
                ca_certs=(ca,),
            )
            assert await rotation.refresh_once() is True
            allowed_serials.add(8200 + generation)
            await asyncio.sleep(0.004)

    semaphore = asyncio.Semaphore(32)

    async def request_once():
        async with semaphore:
            cert, response = await tls_tests._tls_request(port, peer_context)
            observed_serials.append(cert.serial_number)
            assert cert.serial_number in allowed_serials
            assert response == (tls_tests.PEER_ID + "\\n").encode("ascii")

    try:
        requests = [asyncio.create_task(request_once()) for _ in range(512)]
        rotator = asyncio.create_task(rotate_identity())
        await asyncio.gather(*requests, rotator)
        assert len(observed_serials) == 512
        assert set(observed_serials).issubset(allowed_serials)
        assert rotation.snapshot is not None
        assert rotation.snapshot.generation == 9

        client.denied = True
        with pytest.raises(tls_tests.SpiffeX509WorkloadApiError, match="no safe current"):
            await rotation.refresh_once()
        assert rotation.snapshot is None
        attempts = await asyncio.gather(
            *(tls_tests._tls_request(port, peer_context) for _ in range(12)),
            return_exceptions=True,
        )
        assert all(
            isinstance(result, (ssl.SSLError, OSError, ConnectionError))
            for result in attempts
        )
    finally:
        server.close()
        await server.wait_closed()
        await rotation.close()
