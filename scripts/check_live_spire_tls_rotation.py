from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import ssl
import tempfile
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from ada_ledger.host import ManagedRuntimeASGI
from ada_ledger.spiffe_x509_workload_api import SpiffeX509WorkloadApiClient
from ada_ledger.x509_tls_rotation import SpiffeTlsRouterConfigMixin


class _Ledger:
    async def health_check(self) -> bool:
        return True


class _SmokeRuntime:
    """Side-effect-free ASGI target used only by this smoke test."""

    def __init__(self, client: SpiffeX509WorkloadApiClient) -> None:
        self.ledger = _Ledger()
        self.x509_workload_api_client = client
        self.peer_id: str | None = None
        self.connection_id: str | None = None

    async def app(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        self.peer_id = scope.get("state", {}).get("adae_verified_transport_peer").spiffe_id.value
        self.connection_id = scope.get("state", {}).get("adae_transport_connection_id")
        body = b"ADAE-SPIRE-ANYCORN-ROTATION-OK"
        await send({
            "type": "http.response.start",
            "status": 200,
            "headers": [
                (b"content-type", b"text/plain"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"connection", b"close"),
            ],
        })
        await send({"type": "http.response.body", "body": body})

    async def close(self) -> None:
        return None


async def main() -> int:
    parser = argparse.ArgumentParser(description="Exercise ADAE's rotating mTLS listener against a live SPIRE agent")
    parser.add_argument("--socket", default=os.environ.get("ADAE_SPIFFE_WORKLOAD_API_SOCKET"))
    parser.add_argument("--spiffe-id", default=os.environ.get("ADAE_SPIFFE_X509_SVID_ID"))
    parser.add_argument("--server-name", default=os.environ.get("ADAE_MTLS_SERVER_NAME"))
    parser.add_argument("--bind-host", default="127.0.0.1")
    args = parser.parse_args()
    if not args.socket or not args.spiffe_id or not args.server_name:
        parser.error("set --socket, --spiffe-id and --server-name or their ADAE environment variables")
    if not Path(args.socket).is_absolute():
        parser.error("SPIFFE Workload API socket must be an absolute path")

    client = SpiffeX509WorkloadApiClient(socket_path=args.socket, spiffe_id=args.spiffe_id)
    runtime = _SmokeRuntime(client)
    app = ManagedRuntimeASGI(
        lambda: runtime,
        x509_server_spiffe_id=args.spiffe_id,
        x509_server_name=args.server_name,
        x509_trust_domain=client.trust_domain,
        x509_allowed_peer_spiffe_ids=(args.spiffe_id,),
    )

    try:
        await client.start()
        bundle = client.get_bundle(client.trust_domain)
        material = client.get_svid()
        leaf = material.certificate_chain[0]
        sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = sans.get_values_for_type(x509.DNSName)
        if args.server_name not in dns_names:
            raise RuntimeError("SPIRE server SVID lacks the configured DNS SAN")

        try:
            from anycorn import serve
            from anycorn.config import Config
        except ImportError as exc:
            raise RuntimeError("install ADAE with the [host] extra to run this smoke test") from exc

        class RotatingConfig(SpiffeTlsRouterConfigMixin, Config):
            pass

        with socket.socket() as reserved:
            reserved.bind((args.bind_host, 0))
            port = reserved.getsockname()[1]

        config = RotatingConfig(app)
        config.bind = [f"{args.bind_host}:{port}"]
        stopped = asyncio.Event()
        serving = asyncio.create_task(serve(app, config, shutdown_trigger=stopped.wait))
        try:
            for _ in range(100):
                if app._transport_peer_verifier is not None:
                    break
                await asyncio.sleep(0.02)
            reader = None
            writer = None
            client_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            trust_pem = b"".join(cert.public_bytes(Encoding.PEM) for cert in bundle.bundles[f"spiffe://{client.trust_domain}"])
            client_context.load_verify_locations(cadata=trust_pem.decode("ascii"))
            with tempfile.TemporaryDirectory(prefix="adae-live-spire-client-") as directory:
                os.chmod(directory, 0o700)
                cert_path = Path(directory) / "client-chain.pem"
                key_path = Path(directory) / "client-key.pem"
                cert_path.write_bytes(material.certificate_chain_pem())
                key_path.write_bytes(material.private_key_pem())
                cert_path.chmod(0o600)
                key_path.chmod(0o600)
                client_context.load_cert_chain(str(cert_path), str(key_path))

                last_error: Exception | None = None
                for _ in range(60):
                    try:
                        reader, writer = await asyncio.open_connection(
                            args.bind_host, port, ssl=client_context, server_hostname=args.server_name,
                        )
                        break
                    except (OSError, ssl.SSLError) as exc:
                        last_error = exc
                        await asyncio.sleep(0.05)
                if writer is None or reader is None:
                    raise RuntimeError("Anycorn TLS listener did not become ready") from last_error
                writer.write(
                    b"GET /mcp HTTP/1.1\r\n"
                    + f"Host: {args.server_name}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                )
                await writer.drain()
                response = await asyncio.wait_for(reader.read(), timeout=5)
                writer.close()
                await writer.wait_closed()
                writer = None

            # Negative probe: no client certificate must be denied before the
            # test runtime receives the request. Depending on TLS version, the
            # denial may occur during handshake or at the ASGI peer gate.
            no_cert_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            no_cert_context.load_verify_locations(cadata=trust_pem.decode("ascii"))
            try:
                no_cert_reader, no_cert_writer = await asyncio.open_connection(
                    args.bind_host, port, ssl=no_cert_context, server_hostname=args.server_name,
                )
                no_cert_writer.write(
                    b"GET /mcp HTTP/1.1\r\n"
                    + f"Host: {args.server_name}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                )
                await no_cert_writer.drain()
                no_cert_response = await asyncio.wait_for(no_cert_reader.read(), timeout=5)
                no_cert_writer.close()
                await no_cert_writer.wait_closed()
                if no_cert_response.startswith(b"HTTP/1.1 403"):
                    no_cert_result = "request rejected with HTTP 403"
                elif not no_cert_response:
                    no_cert_result = "TLS connection closed without a client certificate"
                else:
                    raise RuntimeError("request without a client X.509-SVID was not denied")
            except ssl.SSLError:
                no_cert_result = "TLS handshake rejected without client certificate"

            if not response.startswith(b"HTTP/1.1 200") or b"ADAE-SPIRE-ANYCORN-ROTATION-OK" not in response:
                raise RuntimeError("Anycorn did not return the expected protected test response")
            if runtime.peer_id != args.spiffe_id or not runtime.connection_id or len(runtime.connection_id) != 64:
                raise RuntimeError("ASGI request did not contain a verified peer identity and connection binding")
            rotation = app._tls_rotation
            if rotation is None or rotation.snapshot is None:
                raise RuntimeError("SPIRE TLS rotation manager did not publish a current listener snapshot")
            print(json.dumps({
                "status": "passed",
                "server": "Anycorn 0.20.1",
                "identity_provider": "SPIRE Workload API",
                "spiffe_id": args.spiffe_id,
                "server_name": args.server_name,
                "server_certificate_serial": str(leaf.serial_number),
                "trust_anchor_count": len(bundle.bundles[f"spiffe://{client.trust_domain}"]),
                "crl_count": len(bundle.crls),
                "rotation_generation": rotation.snapshot.generation,
                "verified_request_peer": runtime.peer_id,
                "connection_binding_present": bool(runtime.connection_id),
                "response": "ADAE-SPIRE-ANYCORN-ROTATION-OK",
                "no_client_certificate": no_cert_result,
            }, sort_keys=True))
            return 0
        finally:
            if writer is not None:
                writer.close()
                await writer.wait_closed()
            stopped.set()
            await asyncio.wait_for(serving, timeout=10)
    finally:
        await client.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
