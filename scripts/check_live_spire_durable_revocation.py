#!/usr/bin/env python3
"""Exercise ADAE's durable certificate revocation with real SPIRE-issued mTLS SVIDs.

The test intentionally distinguishes ADAE's application-level durable revocation
from native X.509 CRL checking. SPIRE 1.16.0's Workload API response builder does
not populate the optional CRL field, so the live lab records that limitation.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import ssl
import sys
import time
from pathlib import Path
from typing import Any

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ada_ledger.connection_guard import (
    LedgerRevocationOracle,
    RevocationConnectionGuard,
    certificate_thumbprint,
)
from ada_ledger.postgres import PostgresLedger
from ada_ledger.revocation_subjects import certificate_subject_digest

ISSUER = "https://adae.invalid/test-issuer"
AUDIENCE = "adae-live-spire-revocation-test"
SERVER_ID = "spiffe://example.org/ns/production/sa/adae-inbound-server"
CLIENT_ID = "spiffe://example.org/ns/production/sa/adae-outbound-client"


def _pem_leaf(path: Path) -> tuple[bytes, x509.Certificate]:
    certs = x509.load_pem_x509_certificates(path.read_bytes())
    if not certs:
        raise RuntimeError(f"no X.509 certificate found in {path}")
    leaf = certs[0]
    return leaf.public_bytes(serialization.Encoding.DER), leaf


def _snapshot(directory: Path, expected_spiffe_id: str) -> dict[str, Any]:
    report = json.loads((directory / "snapshot.json").read_text(encoding="utf-8"))
    if report.get("status") != "passed" or report.get("spiffe_id") != expected_spiffe_id:
        raise RuntimeError(f"SPIRE snapshot does not contain the expected identity: {report}")
    for name in ("svid-chain.pem", "svid-key.pem", "trust-bundle.pem"):
        if not (directory / name).is_file():
            raise RuntimeError(f"SPIRE snapshot is missing {name}: {directory}")
    return report


def _token(key: ec.EllipticCurvePrivateKey, *, tenant_id: str, thumbprint: str) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": ISSUER, "aud": AUDIENCE, "sub": CLIENT_ID, "tenant_id": tenant_id,
            "iat": now, "exp": now + 300, "cnf": {"x5t#S256": thumbprint},
        },
        key,
        algorithm="ES256",
        headers={"typ": "JWT", "kid": "adae-live-spire-test-key"},
    )


async def _read_response(reader: asyncio.StreamReader) -> tuple[int, dict[str, str], bytes]:
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
    lines = head.split(b"\r\n")
    status = int(lines[0].split(b" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line or b":" not in line:
            continue
        name, value = line.split(b":", 1)
        headers[name.decode("ascii").strip().lower()] = value.decode("latin-1").strip()
    length = int(headers.get("content-length", "0"))
    body = await asyncio.wait_for(reader.readexactly(length), timeout=5) if length else b""
    return status, headers, body


async def _run(args: argparse.Namespace) -> dict[str, Any]:
    server_dir, client_dir = Path(args.server_snapshot), Path(args.client_snapshot)
    server_report, client_report = _snapshot(server_dir, SERVER_ID), _snapshot(client_dir, CLIENT_ID)
    _server_der, server_leaf = _pem_leaf(server_dir / "svid-chain.pem")
    client_der, client_leaf = _pem_leaf(client_dir / "svid-chain.pem")
    try:
        server_san = server_leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise RuntimeError("SPIRE server SVID has no SAN") from exc
    if args.server_name not in server_san.get_values_for_type(x509.DNSName):
        raise RuntimeError("SPIRE server SVID lacks the configured server DNS SAN")

    client_context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH, cafile=str(client_dir / "trust-bundle.pem")
    )
    client_context.minimum_version = ssl.TLSVersion.TLSv1_2
    client_context.load_cert_chain(
        str(client_dir / "svid-chain.pem"), str(client_dir / "svid-key.pem")
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.minimum_version = ssl.TLSVersion.TLSv1_2
    server_context.load_cert_chain(
        str(server_dir / "svid-chain.pem"), str(server_dir / "svid-key.pem")
    )
    server_context.load_verify_locations(cafile=str(server_dir / "trust-bundle.pem"))
    server_context.verify_mode = ssl.CERT_REQUIRED

    dsn = os.environ.get("ADA_TEST_DATABASE_URL")
    if not dsn:
        raise RuntimeError("ADA_TEST_DATABASE_URL is required for durable live revocation")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
    from adae_testkit import new_tenant, revoke

    tenant_id = new_tenant(dsn)
    ledger = PostgresLedger(dsn, min_size=1, max_size=3)
    await ledger.open()
    app_calls = 0
    private_signing_key = ec.generate_private_key(ec.SECP256R1())
    client_thumbprint = certificate_thumbprint(client_der)
    token = _token(private_signing_key, tenant_id=tenant_id, thumbprint=client_thumbprint)

    async def protected_app(scope, receive, send):
        nonlocal app_calls
        app_calls += 1
        auth_values = [
            value for name, value in scope.get("headers", []) if name.lower() == b"authorization"
        ]
        status, body = 401, b'{"error":"invalid_token"}'
        if len(auth_values) == 1 and auth_values[0].startswith(b"Bearer "):
            try:
                claims = jwt.decode(
                    auth_values[0][7:].decode("ascii"),
                    private_signing_key.public_key(),
                    algorithms=["ES256"],
                    issuer=ISSUER,
                    audience=AUDIENCE,
                    options={"require": ["iss", "aud", "sub", "iat", "exp", "cnf"]},
                )
                if claims.get("tenant_id") != tenant_id or claims.get("sub") != CLIENT_ID:
                    raise jwt.InvalidTokenError("unexpected subject or tenant")
                status, body = 200, b'{"authorized":true}'
            except (jwt.InvalidTokenError, UnicodeError, ValueError):
                pass
        await send({
            "type": "http.response.start", "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"connection", b"keep-alive"),
            ],
        })
        await send({"type": "http.response.body", "body": body})

    guard = RevocationConnectionGuard(
        protected_app,
        oracle=LedgerRevocationOracle(ledger),
        trust_domain_tenants={"example.org": tenant_id},
        require_identity=True,
        require_certificate_bound_token=True,
    )
    server_errors: list[str] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ssl_object = writer.get_extra_info("ssl_object")
        peer_der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        if not peer_der:
            writer.close()
            await writer.wait_closed()
            return
        peer_cert = x509.load_der_x509_certificate(peer_der)
        peer_pem = peer_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        peername, sockname = writer.get_extra_info("peername"), writer.get_extra_info("sockname")
        if not peername or not sockname:
            writer.close()
            await writer.wait_closed()
            return
        try:
            while not reader.at_eof() and not writer.is_closing():
                try:
                    raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15)
                except (asyncio.IncompleteReadError, TimeoutError):
                    break
                lines = raw.split(b"\r\n")
                request_line = lines[0].decode("ascii", "strict").split(" ")
                if len(request_line) != 3:
                    break
                headers = []
                for line in lines[1:]:
                    if line and b":" in line:
                        name, value = line.split(b":", 1)
                        headers.append((name.strip().lower(), value.strip()))
                scope = {
                    "type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"},
                    "http_version": "1.1", "method": request_line[0], "scheme": "https",
                    "path": request_line[1], "raw_path": request_line[1].encode("ascii"),
                    "query_string": b"", "root_path": "", "headers": headers,
                    "client": (str(peername[0]), int(peername[1])),
                    "server": (str(sockname[0]), int(sockname[1])), "state": {},
                    "extensions": {
                        "tls": {"client_cert_chain": [peer_pem]},
                        "adae.close_connection": writer.close,
                    },
                }
                response_started = False
                close_after_response = False

                async def receive():
                    return {"type": "http.request", "body": b"", "more_body": False}

                async def send(message):
                    nonlocal response_started, close_after_response
                    if message.get("type") == "http.response.start":
                        status = int(message["status"])
                        response_headers = list(message.get("headers", []))
                        close_after_response = any(
                            name.lower() == b"connection" and value.lower() == b"close"
                            for name, value in response_headers
                        )
                        phrase = {
                            200: "OK", 401: "Unauthorized", 403: "Forbidden",
                            409: "Conflict", 503: "Service Unavailable",
                        }.get(status, "Response")
                        head = f"HTTP/1.1 {status} {phrase}\r\n".encode("ascii")
                        head += b"".join(
                            name + b": " + value + b"\r\n" for name, value in response_headers
                        )
                        writer.write(head + b"\r\n")
                        response_started = True
                    elif message.get("type") == "http.response.body":
                        if not response_started:
                            raise RuntimeError("ASGI body sent before response start")
                        writer.write(message.get("body", b""))
                        await writer.drain()

                await guard(scope, receive, send)
                if writer.is_closing() or close_after_response:
                    break
        except (OSError, ssl.SSLError, UnicodeError, ValueError, RuntimeError) as exc:
            server_errors.append(f"{type(exc).__name__}: {exc}")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_context)
    port = int(server.sockets[0].getsockname()[1])
    subject_digest = certificate_subject_digest(client_thumbprint)
    count = 6000 if args.rotation_control else 2
    latency_ms = []
    overlap_count = 0
    records: list[dict[str, Any]] = []
    client_writer: asyncio.StreamWriter | None = None
    try:
        reader, client_writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=client_context, server_hostname=args.server_name,
        )
        local_port = int(client_writer.get_extra_info("sockname")[1])
        started = time.monotonic()
        for index in range(count):
            if args.rotation_control:
                await asyncio.sleep(max(0, started + index / 50 - time.monotonic()))
                if index == 100:
                    (args.rotation_control / "running").touch()
                if (args.rotation_control / "activated").exists():
                    overlap_count += 1
            before = time.monotonic()
            client_writer.write((
                f"GET /protected HTTP/1.1\r\nHost: {args.server_name}\r\n"
                f"Authorization: Bearer {token}\r\nConnection: keep-alive\r\n\r\n"
            ).encode("ascii"))
            await client_writer.drain()
            status, _headers, body = await _read_response(reader)
            latency_ms.append((time.monotonic() - before) * 1000)
            if index in (0, count - 1):
                records.append({"request": index + 1, "status": status, "body": body.decode("ascii")})
            if status != 200:
                raise RuntimeError(f"pre-revocation request was denied: {status} {body!r}")
        if int(client_writer.get_extra_info("sockname")[1]) != local_port:
            raise RuntimeError("pre-revocation requests did not reuse the same client socket")

        elapsed = time.monotonic() - started
        if args.rotation_control and not (0 < overlap_count < count):
            raise RuntimeError("no verified requests on both sides of CA activation")
        revoked_epoch = await revoke(
            ledger, tenant_id, subject_digest, reason="security_test_certificate_revocation"
        )
        victims = await guard.on_revocation([subject_digest])
        if len(victims) != 1:
            raise RuntimeError(f"expected one active mTLS connection to be closed, found {victims}")
        eof = await asyncio.wait_for(reader.read(), timeout=5)
        if eof != b"":
            raise RuntimeError("revocation push did not close the existing mTLS socket")
        client_writer.close()
        await client_writer.wait_closed()
        client_writer = None

        # Without a native CRL, TLS can complete; ADAE's durable guard must deny
        # the freshly connected client before calling the protected application.
        reader2, writer2 = await asyncio.open_connection(
            "127.0.0.1", port, ssl=client_context, server_hostname=args.server_name,
        )
        try:
            writer2.write((
                f"GET /protected HTTP/1.1\r\nHost: {args.server_name}\r\n"
                f"Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ).encode("ascii"))
            await writer2.drain()
            status, response_headers, body = await _read_response(reader2)
            if status != 403 or b"connection_revoked" not in body:
                raise RuntimeError(f"fresh mTLS request not denied by durable revocation: {status} {body!r}")
            records.append({
                "request": count + 1, "status": status, "reason": "connection_revoked",
                "connection": response_headers.get("connection"),
            })
        finally:
            writer2.close()
            await writer2.wait_closed()

        if app_calls != count:
            raise RuntimeError(f"revoked request reached protected app (calls={app_calls})")
        if server_errors:
            raise RuntimeError(f"server harness errors: {server_errors}")
        return {
            "schema_version": "adae.live-spire-durable-certificate-revocation.v1",
            "status": "passed",
            "identity_provider": "SPIRE Workload API",
            "server_identity": {
                "spiffe_id": SERVER_ID, "leaf_serial": str(server_leaf.serial_number),
                "sha256": server_leaf.fingerprint(hashes.SHA256()).hex(),
            },
            "client_identity": {
                "spiffe_id": CLIENT_ID, "leaf_serial": str(client_leaf.serial_number),
                "sha256": client_leaf.fingerprint(hashes.SHA256()).hex(),
            },
            "trust_domain": "example.org",
            "mutual_tls": True,
            "same_keepalive_socket_before_revocation": True,
            "revocation": {
                "subject_type": "x509_certificate_sha256_thumbprint",
                "subject_digest": subject_digest,
                "committed_epoch": revoked_epoch,
                "active_connection_closed_immediately": bool(victims) and eof == b"",
                "fresh_tls_handshake_after_revocation": True,
                "fresh_application_request_denied_before_handler": True,
                "protected_application_calls": app_calls,
            },
            "requests": records,
            "traffic": {"accepted": count, "during_new_root_overlap": overlap_count,
                        "rate_per_second": count / elapsed,
                        "latency_ms": {f"p{p}": sorted(latency_ms)[(count*p+99)//100-1]
                                       for p in (50, 95, 99)}},
            "workload_api": {
                "server_crls_published": server_report.get("workload_api_crl_count", 0),
                "client_crls_published": client_report.get("workload_api_crl_count", 0),
                "native_crl_publication_or_leaf_revocation_tested": False,
            },
            "limitations": [
                "Proves ADAE durable certificate-fingerprint revocation and push teardown with real SPIRE-issued SVIDs.",
                "Does not prove native SPIRE Workload API CRL publication or TLS-layer CRL rejection; this SPIRE 1.16.0 lab published zero CRLs.",
                "A fresh TLS handshake succeeds after revocation but ADAE denies the request before protected application code runs.",
            ],
            "tenant_id": tenant_id,
        }
    finally:
        if client_writer is not None:
            client_writer.close()
            await client_writer.wait_closed()
        server.close()
        await server.wait_closed()
        await ledger.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-snapshot", required=True)
    parser.add_argument("--client-snapshot", required=True)
    parser.add_argument("--server-name", default="localhost")
    parser.add_argument("--rotation-control", type=Path)
    parser.add_argument("--json-out", required=True)
    args = parser.parse_args()
    report = asyncio.run(_run(args))
    output = Path(args.json_out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True, indent=2))
    print(f"Evidence saved to: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
