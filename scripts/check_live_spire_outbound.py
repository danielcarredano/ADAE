from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from ada_ledger.interop import parse_spiffe_id
from ada_ledger.spiffe_x509_outbound import (
    SpiffeX509OutboundClient,
    SpiffeX509OutboundError,
)
from ada_ledger.spiffe_x509_workload_api import SpiffeX509WorkloadApiClient
from ada_ledger.x509_crl import PemFileX509CrlProvider
from ada_ledger.x509_svid import SpiffeX509SvidVerifier

_BODY = b"ADAE-LIVE-SPIRE-INDEPENDENT-WORKLOADS-OK"


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temporary.chmod(0o600)
    os.replace(temporary, path)


def _trust_pem(bundle: tuple[x509.Certificate, ...]) -> bytes:
    return b"".join(item.public_bytes(Encoding.PEM) for item in bundle)


async def _server_worker(args: argparse.Namespace) -> int:
    api = SpiffeX509WorkloadApiClient(socket_path=args.socket, spiffe_id=args.server_spiffe_id)
    finished = asyncio.Event()
    report: dict[str, Any] = {"role": "server", "status": "failed"}
    server: asyncio.AbstractServer | None = None
    try:
        await api.start()
        svid = api.get_svid()
        bundle = api.get_bundle(api.trust_domain)
        trust_key = f"spiffe://{api.trust_domain}"
        roots = bundle.bundles.get(trust_key)
        if not roots:
            raise RuntimeError("SPIRE Workload API did not return the local trust bundle")
        if svid.spiffe_id != args.server_spiffe_id:
            raise RuntimeError("server workload received a different SPIFFE identity")
        leaf = svid.certificate_chain[0]
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if args.server_name not in san.get_values_for_type(x509.DNSName):
            raise RuntimeError("server SVID does not include the configured server DNS SAN")

        with tempfile.TemporaryDirectory(prefix="adae-live-spire-server-") as directory:
            os.chmod(directory, 0o700)
            cert_path = Path(directory) / "server-chain.pem"
            key_path = Path(directory) / "server-key.pem"
            cert_path.write_bytes(svid.certificate_chain_pem())
            key_path.write_bytes(svid.private_key_pem())
            cert_path.chmod(0o600)
            key_path.chmod(0o600)
            verifier = SpiffeX509SvidVerifier(
                trust_bundle_pem=_trust_pem(tuple(roots)),
                trust_domain=api.trust_domain,
                allowed_spiffe_ids=(args.client_spiffe_id,),
                crls=bundle.crls,
            )
            context = verifier.create_server_context(
                certificate_chain_file=cert_path,
                private_key_file=key_path,
            )

            async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    ssl_object = writer.get_extra_info("ssl_object")
                    peer = verifier.verify_ssl_object(ssl_object)
                    request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
                    if not request.startswith(b"GET /live-spire-mtls HTTP/1.1\r\n"):
                        raise RuntimeError("unexpected live test HTTP request")
                    writer.write(
                        b"HTTP/1.1 200 OK\r\n"
                        + b"Content-Type: text/plain\r\n"
                        + b"Content-Length: " + str(len(_BODY)).encode("ascii") + b"\r\n"
                        + b"Connection: close\r\n\r\n"
                        + _BODY
                    )
                    await writer.drain()
                    report.update({
                        "status": "passed",
                        "server_spiffe_id": svid.spiffe_id,
                        "server_certificate_serial": str(leaf.serial_number),
                        "server_certificate_sha256": leaf.fingerprint(hashes.SHA256()).hex(),
                        "verified_client_spiffe_id": peer.spiffe_id.value,
                        "verified_client_certificate_serial": str(peer.serial_number),
                        "verified_client_certificate_sha256": peer.sha256_fingerprint,
                        "trust_bundle_generation": bundle.generation,
                        "trust_bundle_root_count": len(roots),
                        "crls_published_by_workload_api": len(bundle.crls),
                        "http_request_received_after_peer_verification": True,
                    })
                except Exception as exc:  # noqa: BLE001 - lab harness records all worker failures
                    report.update({"error": type(exc).__name__, "detail": str(exc)[:240]})
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass
                    finished.set()

            server = await asyncio.start_server(handle, args.bind_host, args.port, ssl=context)
            _write_json(Path(args.ready_file), {
                "status": "ready",
                "role": "server",
                "spiffe_id": svid.spiffe_id,
                "certificate_serial": str(leaf.serial_number),
                "port": args.port,
            })
            try:
                await asyncio.wait_for(finished.wait(), timeout=args.worker_timeout)
            except TimeoutError:
                if not args.expect_no_request:
                    raise
                report.update({
                    "status": "passed",
                    "server_spiffe_id": svid.spiffe_id,
                    "server_certificate_serial": str(leaf.serial_number),
                    "trust_bundle_generation": bundle.generation,
                    "trust_bundle_root_count": len(roots),
                    "crls_published_by_workload_api": len(bundle.crls),
                    "no_http_request_reached_server": True,
                    "expected_reason": "client rejected the server certificate during TLS handshake",
                })
        _write_json(Path(args.report_file), report)
        return 0 if report.get("status") == "passed" else 1
    except Exception as exc:  # noqa: BLE001 - lab harness records all worker failures
        report.update({"error": type(exc).__name__, "detail": str(exc)[:240]})
        _write_json(Path(args.report_file), report)
        return 1
    finally:
        if server is not None:
            server.close()
            await server.wait_closed()
        await api.close()


async def _client_worker(args: argparse.Namespace) -> int:
    api = SpiffeX509WorkloadApiClient(socket_path=args.socket, spiffe_id=args.client_spiffe_id)
    crl_provider = None if args.crl_file is None else PemFileX509CrlProvider(args.crl_file)
    client = SpiffeX509OutboundClient(
        api,
        peer_trust_domain=parse_spiffe_id(args.server_spiffe_id).trust_domain,
        allowed_server_spiffe_ids=(args.server_spiffe_id,),
        require_server_crl=args.crl_file is not None,
        additional_crl_provider=crl_provider,
        refresh_interval_seconds=1,
        connection_timeout_seconds=5,
        maximum_response_bytes=4096,
    )
    report: dict[str, Any] = {"role": "client", "status": "failed"}
    try:
        await client.start()
        try:
            response = await client.request("GET", f"https://{args.server_name}:{args.port}/live-spire-mtls")
        except SpiffeX509OutboundError as exc:
            if args.expect_revoked and args.crl_file:
                report.update({
                    "status": "passed",
                    "client_spiffe_id": args.client_spiffe_id,
                    "revocation_enforced": True,
                    "revoked_peer_rejected_during_tls": True,
                    "expected_tls_rejection": type(exc).__name__,
                    "expected_detail": str(exc)[:240],
                })
                _write_json(Path(args.report_file), report)
                return 0
            raise
        if args.expect_revoked:
            raise RuntimeError("revoked server certificate was unexpectedly accepted")
        if response.status != 200 or response.body != _BODY:
            raise RuntimeError("outbound mTLS server returned an unexpected response")
        snapshot = client.snapshot
        report.update({
            "status": "passed",
            "client_spiffe_id": response.client_spiffe_id,
            "client_certificate_fingerprint": None if snapshot is None else snapshot.client_certificate_fingerprint,
            "peer_spiffe_id": response.peer_spiffe_id,
            "peer_certificate_sha256": response.peer_certificate_fingerprint,
            "identity_generation": response.identity_generation,
            "http_status": response.status,
            "body": response.body.decode("ascii"),
        })
        _write_json(Path(args.report_file), report)
        return 0
    except Exception as exc:  # noqa: BLE001 - lab harness records all worker failures
        report.update({"error": type(exc).__name__, "detail": str(exc)[:240]})
        _write_json(Path(args.report_file), report)
        return 1
    finally:
        await client.close()


def _spawn_as_uid(args: argparse.Namespace, uid: int, command: list[str], log_path: Path) -> subprocess.Popen:
    log = log_path.open("wb")
    process = subprocess.Popen(
        ["setpriv", "--reuid", str(uid), "--regid", str(uid), "--clear-groups", *command],
        cwd=args.project_root,
        env={**os.environ, "PYTHONPATH": str(Path(args.project_root) / "src")},
        stdout=log,
        stderr=subprocess.STDOUT,
        close_fds=True,
    )
    process._adae_log_handle = log  # type: ignore[attr-defined]
    process._adae_log_path = log_path  # type: ignore[attr-defined]
    return process


def _wait_for_file(path: Path, process: subprocess.Popen, timeout: float, label: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            return
        if process.poll() is not None:
            break
        time.sleep(0.05)
    log_path = getattr(process, "_adae_log_path", None)
    log_tail = ""
    if log_path is not None and Path(log_path).is_file():
        try:
            log_tail = "\nworker log tail: " + "\n".join(Path(log_path).read_text(encoding="utf-8", errors="replace").splitlines()[-40:])
        except OSError:
            pass
    raise RuntimeError(f"{label} did not become ready (exit={process.poll()}){log_tail}")


def _run_independent_workloads(args: argparse.Namespace) -> dict[str, Any]:
    if os.geteuid() != 0:
        raise RuntimeError("the disposable Unix-UID integration harness must be run as root")
    if not Path(args.socket).is_absolute():
        raise RuntimeError("SPIFFE Workload API socket path must be absolute")
    result_dir = Path(args.result_dir)
    result_dir.mkdir(parents=True, exist_ok=True)
    role_dirs = {}
    for role, uid in (("server", args.server_uid), ("client", args.client_uid)):
        directory = Path(tempfile.mkdtemp(prefix=f"adae-{role}-", dir=result_dir.parent))
        role_dirs[role] = directory
        os.chown(directory, uid, uid)
    server_id = args.server_spiffe_id
    client_id = args.client_spiffe_id
    port_socket = socket.socket()
    port_socket.bind((args.bind_host, 0))
    port = port_socket.getsockname()[1]
    port_socket.close()

    base = [
        str(Path(args.python).absolute()), str(Path(__file__).resolve()),
        "--mode", "server", "--socket", args.socket,
        "--server-spiffe-id", server_id, "--client-spiffe-id", client_id,
        "--server-name", args.server_name,
        "--bind-host", args.bind_host, "--port", str(port),
        "--worker-timeout", str(min(args.timeout, 4) if args.expect_revoked else args.timeout),
    ]
    if args.expect_revoked:
        base.append("--expect-no-request")
    server_ready = role_dirs["server"] / "server-ready.json"
    server_report = role_dirs["server"] / "server-report.json"
    client_report = role_dirs["client"] / "client-report.json"
    server_command = base + ["--ready-file", str(server_ready), "--report-file", str(server_report)]
    server = _spawn_as_uid(args, args.server_uid, server_command, result_dir / "server.log")
    client: subprocess.Popen | None = None
    try:
        _wait_for_file(server_ready, server, args.timeout, "server workload")
        client_command = [
            str(Path(args.python).absolute()), str(Path(__file__).resolve()),
            "--mode", "client", "--socket", args.socket,
            "--server-spiffe-id", server_id, "--client-spiffe-id", client_id,
            "--server-name", args.server_name,
            "--bind-host", args.bind_host, "--port", str(port),
            "--report-file", str(client_report),
        ]
        if args.crl_file:
            client_command.extend(["--crl-file", args.crl_file])
        if args.expect_revoked:
            client_command.append("--expect-revoked")
        client = _spawn_as_uid(args, args.client_uid, client_command, result_dir / "client.log")
        client.wait(timeout=args.timeout)
        server.wait(timeout=args.timeout)
        client_result = json.loads(client_report.read_text(encoding="utf-8")) if client_report.exists() else {}
        server_result = json.loads(server_report.read_text(encoding="utf-8")) if server_report.exists() else {}
        common = (
            client.returncode == 0
            and server.returncode == 0
            and client_result.get("status") == "passed"
            and server_result.get("status") == "passed"
            and server_result.get("server_spiffe_id") == server_id
        )
        if args.expect_revoked:
            passed = (
                common
                and client_result.get("client_spiffe_id") == client_id
                and client_result.get("revocation_enforced") is True
                and client_result.get("revoked_peer_rejected_during_tls") is True
                and server_result.get("no_http_request_reached_server") is True
            )
        else:
            passed = (
                common
                and client_result.get("client_spiffe_id") == client_id
                and client_result.get("peer_spiffe_id") == server_id
                and server_result.get("verified_client_spiffe_id") == client_id
            )
        return {
            "schema_version": "adae.live-spire-outbound.v1",
            "status": "passed" if passed else "failed",
            "identity_provider": "official SPIRE Workload API",
            "server_process_uid": args.server_uid,
            "client_process_uid": args.client_uid,
            "server_spiffe_id": server_id,
            "client_spiffe_id": client_id,
            "same_identity_used_for_both_roles": server_id == client_id,
            "server": server_result,
            "client": client_result,
            "crl_file": args.crl_file,
            "expected_revocation_test": args.expect_revoked,
            "server_exit_code": server.returncode,
            "client_exit_code": client.returncode,
        }
    finally:
        if client is not None and client.poll() is None:
            client.terminate()
            client.wait(timeout=3)
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=3)
        for proc in (server, client):
            handle = getattr(proc, "_adae_log_handle", None) if proc is not None else None
            if handle is not None:
                handle.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Test ADAE outbound mTLS with independent live SPIRE workloads")
    parser.add_argument("--mode", choices=("orchestrator", "server", "client"), default="orchestrator")
    parser.add_argument("--socket", default=os.environ.get("ADAE_SPIFFE_WORKLOAD_API_SOCKET", "/run/spire/agent/agent.sock"))
    parser.add_argument("--server-spiffe-id", default="spiffe://example.org/ns/production/sa/adae-inbound-server")
    parser.add_argument("--client-spiffe-id", default="spiffe://example.org/ns/production/sa/adae-outbound-client")
    parser.add_argument("--server-name", default="localhost")
    parser.add_argument("--bind-host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--server-uid", type=int, default=2201)
    parser.add_argument("--client-uid", type=int, default=2202)
    project_root = Path(__file__).resolve().parents[1]
    venv_python = project_root / ".venv" / "bin" / "python"
    parser.add_argument("--python", default=str(venv_python if venv_python.exists() else Path(sys.executable).absolute()))
    parser.add_argument("--project-root", default=str(project_root))
    parser.add_argument("--result-dir", default="/tmp/adae-spire-lab/independent-workloads")
    parser.add_argument("--ready-file", default="/tmp/adae-spire-lab/independent-workloads/server-ready.json")
    parser.add_argument("--report-file", default="/tmp/adae-spire-lab/independent-workloads/worker-report.json")
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--worker-timeout", type=float, default=20)
    parser.add_argument("--crl-file")
    parser.add_argument("--expect-revoked", action="store_true")
    parser.add_argument("--expect-no-request", action="store_true")
    return parser


def main() -> int:
    args = _build_parser().parse_args()
    if args.mode == "server":
        result = asyncio.run(_server_worker(args))
    elif args.mode == "client":
        result = asyncio.run(_client_worker(args))
    else:
        try:
            report = _run_independent_workloads(args)
        except Exception as exc:  # noqa: BLE001 - lab harness records all worker failures
            report = {"schema_version": "adae.live-spire-outbound.v1", "status": "failed", "error": type(exc).__name__, "detail": str(exc)[:240]}
        _write_json(Path(args.report_file), report)
        print(json.dumps(report, sort_keys=True))
        result = 0 if report.get("status") == "passed" else 1
    return result


if __name__ == "__main__":
    raise SystemExit(main())
