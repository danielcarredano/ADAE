from __future__ import annotations

import argparse
import asyncio
import json
import os
import ssl
import sys
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from ada_ledger.spiffe_x509_workload_api import SpiffeX509WorkloadApiClient

_BODY = b"ADAE-LIVE-SPIRE-CA-ROTATION-OK"


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temporary.chmod(0o600)
    os.replace(temporary, path)


def _atomic_write(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_bytes(data)
    temporary.chmod(0o600)
    os.replace(temporary, path)


def _certificate_info(cert: x509.Certificate) -> dict[str, str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        spiffe_ids = san.get_values_for_type(x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound:
        spiffe_ids = []
    try:
        skid = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest.hex()
    except x509.ExtensionNotFound:
        skid = ""
    return {
        "serial_number": str(cert.serial_number),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "issuer": cert.issuer.rfc4514_string(),
        "subject": cert.subject.rfc4514_string(),
        "spiffe_id": spiffe_ids[0] if len(spiffe_ids) == 1 else "",
        "subject_key_id": skid,
    }


async def _snapshot(args: argparse.Namespace) -> int:
    if not Path(args.socket).is_absolute():
        raise RuntimeError("SPIFFE Workload API socket path must be absolute")
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(output_dir, 0o700)
    api = SpiffeX509WorkloadApiClient(socket_path=args.socket, spiffe_id=args.spiffe_id)
    try:
        await api.start()
        svid = api.get_svid()
        bundle = api.get_bundle(api.trust_domain)
        trust_key = f"spiffe://{api.trust_domain}"
        roots = bundle.bundles.get(trust_key)
        if not roots:
            raise RuntimeError("SPIRE Workload API returned no local X.509 trust roots")
        if svid.spiffe_id != args.spiffe_id:
            raise RuntimeError("SPIRE Workload API returned a different workload SPIFFE ID")
        cert_path = output_dir / "svid-chain.pem"
        key_path = output_dir / "svid-key.pem"
        bundle_path = output_dir / "trust-bundle.pem"
        _atomic_write(cert_path, svid.certificate_chain_pem())
        _atomic_write(key_path, svid.private_key_pem())
        _atomic_write(bundle_path, b"".join(cert.public_bytes(Encoding.PEM) for cert in roots))
        report = {
            "status": "passed",
            "spiffe_id": svid.spiffe_id,
            "svid_generation": svid.generation,
            "certificate_chain_length": len(svid.certificate_chain),
            "leaf": _certificate_info(svid.certificate_chain[0]),
            "trust_domain": api.trust_domain,
            "trust_bundle_generation": bundle.generation,
            "trust_root_count": len(roots),
            "trust_roots": [_certificate_info(cert) for cert in roots],
            "workload_api_crl_count": len(bundle.crls),
            "private_key_written_to_ephemeral_lab_only": True,
        }
        _write_json(output_dir / "snapshot.json", report)
        print(json.dumps(report, sort_keys=True))
        return 0
    finally:
        await api.close()


def _load_context_cert(directory: Path) -> tuple[Path, Path]:
    cert = directory / "svid-chain.pem"
    key = directory / "svid-key.pem"
    if not cert.is_file() or not key.is_file():
        raise RuntimeError(f"snapshot is missing its certificate or key: {directory}")
    return cert, key


def _peer_spiffe_id(ssl_object: ssl.SSLObject | None) -> str:
    if ssl_object is None:
        return ""
    cert = ssl_object.getpeercert()
    if not cert:
        return ""
    ids = [value for kind, value in cert.get("subjectAltName", ()) if kind == "URI" and value.startswith("spiffe://")]
    return ids[0] if len(ids) == 1 else ""


async def _client_attempt(
    *, client_snapshot: Path, trust_bundle: Path, port: int, server_name: str,
) -> tuple[int | None, str, bool, bool]:
    cert_path, key_path = _load_context_cert(client_snapshot)
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(trust_bundle))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert_path), str(key_path))
    connection_established = False
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port, ssl=context, server_hostname=server_name),
            timeout=5,
        )
        connection_established = True
        writer.write(b"GET /rotation HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), timeout=5)
        writer.close()
        await writer.wait_closed()
        status = None
        if response.startswith(b"HTTP/1.1 "):
            try:
                status = int(response.split(b" ", 2)[1])
            except (IndexError, ValueError):
                status = None
        return status, response[:160].decode("ascii", "replace"), connection_established, False
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        return None, f"{type(exc).__name__}: {str(exc)[:180]}", connection_established, True


async def _probe_one(
    *, server_snapshot: Path, client_snapshot: Path, trust_bundle: Path,
    server_name: str, expected_client_id: str, expect_success: bool,
) -> dict[str, Any]:
    server_cert, server_key = _load_context_cert(server_snapshot)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.minimum_version = ssl.TLSVersion.TLSv1_2
    server_context.load_cert_chain(str(server_cert), str(server_key))
    server_context.load_verify_locations(cafile=str(trust_bundle))
    server_context.verify_mode = ssl.CERT_REQUIRED
    state: dict[str, Any] = {"app_requests": 0, "verified_peer": "", "response_status": None}

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2)
            state["app_requests"] += 1
            state["verified_peer"] = _peer_spiffe_id(writer.get_extra_info("ssl_object"))
            if request.startswith(b"GET /rotation HTTP/1.1\r\n") and state["verified_peer"] == expected_client_id:
                state["response_status"] = 200
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                    + str(len(_BODY)).encode("ascii")
                    + b"\r\nConnection: close\r\n\r\n"
                    + _BODY
                )
            else:
                state["response_status"] = 403
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, OSError, ssl.SSLError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_context)
    port = server.sockets[0].getsockname()[1]
    response_status, detail, connection_established, connection_error = await _client_attempt(
        client_snapshot=client_snapshot, trust_bundle=trust_bundle, port=port, server_name=server_name,
    )
    await asyncio.sleep(0.1)
    server.close()
    await server.wait_closed()
    accepted = (
        state["response_status"] == 200
        and state["app_requests"] == 1
        and state["verified_peer"] == expected_client_id
        and response_status == 200
    )
    denied = state["app_requests"] == 0 and response_status != 200
    passed = accepted if expect_success else denied
    return {
        "status": "passed" if passed else "failed",
        "expected": "accept" if expect_success else "reject-before-application-handler",
        "client_connection_established": connection_established,
        "client_connection_error": connection_error,
        "client_response_status": response_status,
        "client_detail": detail,
        "http_requests_reached_server": state["app_requests"],
        "server_verified_client_spiffe_id": state["verified_peer"],
        "server_http_status": state["response_status"],
    }


async def _probe_old_server_rejected(
    *, old_server_snapshot: Path, new_client_snapshot: Path, trust_bundle: Path,
    server_name: str,
) -> dict[str, Any]:
    old_cert, old_key = _load_context_cert(old_server_snapshot)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(old_cert), str(old_key))
    context.load_verify_locations(cafile=str(trust_bundle))
    context.verify_mode = ssl.CERT_REQUIRED
    state: dict[str, Any] = {"http_requests": 0}

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2)
            state["http_requests"] += 1
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, OSError, ssl.SSLError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]
    response_status, detail, connection_established, connection_error = await _client_attempt(
        client_snapshot=new_client_snapshot, trust_bundle=trust_bundle,
        port=port, server_name=server_name,
    )
    await asyncio.sleep(0.1)
    server.close()
    await server.wait_closed()
    passed = connection_error and response_status is None and state["http_requests"] == 0
    return {
        "status": "passed" if passed else "failed",
        "expected": "reject-old-server-during-certificate-verification",
        "client_connection_established": connection_established,
        "client_connection_error": connection_error,
        "client_response_status": response_status,
        "client_detail": detail,
        "http_requests_reached_old_server": state["http_requests"],
    }


async def _probe(args: argparse.Namespace) -> int:
    old_server = Path(args.old_server_dir)
    old_client = Path(args.old_client_dir)
    new_server = Path(args.new_server_dir)
    new_client = Path(args.new_client_dir)
    trust_bundle = new_client / "trust-bundle.pem"
    if not trust_bundle.is_file():
        raise RuntimeError("new client trust bundle is missing")
    new_server_roots = json.loads((new_server / "snapshot.json").read_text(encoding="utf-8"))["trust_roots"]
    new_client_roots = json.loads((new_client / "snapshot.json").read_text(encoding="utf-8"))["trust_roots"]
    old_server_meta = json.loads((old_server / "snapshot.json").read_text(encoding="utf-8"))
    old_client_meta = json.loads((old_client / "snapshot.json").read_text(encoding="utf-8"))
    new_server_meta = json.loads((new_server / "snapshot.json").read_text(encoding="utf-8"))
    new_client_meta = json.loads((new_client / "snapshot.json").read_text(encoding="utf-8"))
    old_root_ids = {item["subject_key_id"] for item in old_client_meta["trust_roots"]}
    new_root_ids = {item["subject_key_id"] for item in new_client_roots}
    if old_root_ids == new_root_ids or old_root_ids & new_root_ids:
        raise RuntimeError("CA rotation snapshots do not show complete old-root to new-root replacement")
    if new_server_meta["trust_roots"] != new_client_meta["trust_roots"] or new_server_roots != new_client_roots:
        raise RuntimeError("server and client snapshots disagree on the current Workload API trust bundle")
    if new_server_meta["spiffe_id"] != args.server_spiffe_id or new_client_meta["spiffe_id"] != args.client_spiffe_id:
        raise RuntimeError("new Workload API snapshots do not match the registered server/client SPIFFE IDs")
    if old_server_meta["spiffe_id"] != args.server_spiffe_id or old_client_meta["spiffe_id"] != args.client_spiffe_id:
        raise RuntimeError("old Workload API snapshots do not match the registered server/client SPIFFE IDs")
    if len(new_client_roots) != 1:
        raise RuntimeError("post-revocation Workload API trust bundle must contain exactly one new root")
    if old_server_meta["spiffe_id"] == new_server_meta["spiffe_id"] and old_client_meta["spiffe_id"] == new_client_meta["spiffe_id"]:
        pass  # expected stable workload identities while certificates and issuer rotate

    old_client_probe = await _probe_one(
        server_snapshot=new_server, client_snapshot=old_client, trust_bundle=trust_bundle,
        server_name=args.server_name, expected_client_id=args.client_spiffe_id, expect_success=False,
    )
    new_client_probe = await _probe_one(
        server_snapshot=new_server, client_snapshot=new_client, trust_bundle=trust_bundle,
        server_name=args.server_name, expected_client_id=args.client_spiffe_id, expect_success=True,
    )
    old_server_probe = await _probe_old_server_rejected(
        old_server_snapshot=old_server, new_client_snapshot=new_client,
        trust_bundle=trust_bundle, server_name=args.server_name,
    )
    report = {
        "schema_version": "adae.live-spire-ca-rotation.probe.v1",
        "status": "passed" if all(x["status"] == "passed" for x in (old_client_probe, new_client_probe, old_server_probe)) else "failed",
        "old_root_subject_key_ids": sorted(old_root_ids),
        "new_root_subject_key_ids": sorted(new_root_ids),
        "old_server_leaf": old_server_meta["leaf"],
        "old_client_leaf": old_client_meta["leaf"],
        "new_server_leaf": new_server_meta["leaf"],
        "new_client_leaf": new_client_meta["leaf"],
        "probes": {
            "old_client_certificate_rejected_before_http": old_client_probe,
            "new_client_certificate_accepted": new_client_probe,
            "old_server_certificate_rejected_before_http": old_server_probe,
        },
    }
    print(json.dumps(report, sort_keys=True))
    if args.report_file:
        _write_json(Path(args.report_file), report)
    return 0 if report["status"] == "passed" else 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Capture SPIRE-issued X.509 SVIDs and test live CA trust-root rotation")
    sub = parser.add_subparsers(dest="mode", required=True)
    snapshot = sub.add_parser("snapshot", help="capture one workload's current Workload API SVID and trust roots")
    snapshot.add_argument("--socket", required=True)
    snapshot.add_argument("--spiffe-id", required=True)
    snapshot.add_argument("--output-dir", required=True)
    probe = sub.add_parser("probe", help="test old and new live SVIDs against the post-prune trust bundle")
    probe.add_argument("--old-server-dir", required=True)
    probe.add_argument("--old-client-dir", required=True)
    probe.add_argument("--new-server-dir", required=True)
    probe.add_argument("--new-client-dir", required=True)
    probe.add_argument("--server-name", default="localhost")
    probe.add_argument("--server-spiffe-id", required=True)
    probe.add_argument("--client-spiffe-id", required=True)
    probe.add_argument("--report-file")
    return parser


def main() -> int:
    args = _parser().parse_args()
    try:
        if args.mode == "snapshot":
            return asyncio.run(_snapshot(args))
        return asyncio.run(_probe(args))
    except Exception as exc:  # noqa: BLE001 - disposable integration-test boundary
        print(json.dumps({"status": "failed", "error": type(exc).__name__, "detail": str(exc)[:320]}, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
