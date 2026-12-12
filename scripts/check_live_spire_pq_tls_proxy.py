#!/usr/bin/env python3
"""Exercise the actual ADAE PQ TLS proxy against disposable live SPIRE SVIDs.

The script is called by run_live_spire_independent_workloads.sh after CA
rotation. It creates ephemeral ML-DSA policy/observer keys, runs a minimal
ASGI-compatible Unix-socket verifier, makes one hybrid TLS request, and proves
a classical-only client cannot fall back. It uses no customer/hosted systems.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import secrets
import socket
import stat
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SERVER_UID = 2201
CLIENT_UID = 2202
SERVER_SPIFFE_ID = "spiffe://example.org/ns/production/sa/adae-inbound-server"
CLIENT_SPIFFE_ID = "spiffe://example.org/ns/production/sa/adae-outbound-client"
POLICY_KID = "adae-live-pq-proxy-policy"
OBSERVER_KID = "adae-live-pq-proxy-observer"
POLICY_ISSUER = "urn:adae:crypto-policy-authority:live-spire-test"
TENANT_ID = "adae-live-spire-transport-test"


def _b64u(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _stamp(value: datetime) -> str:
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _atomic_write(path: Path, value: bytes, mode: int, owner: int = SERVER_UID) -> None:
    path.write_bytes(value)
    os.chmod(path, mode)
    os.chown(path, owner, owner)


def _reserve_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _wait_socket(path: Path, process: subprocess.Popen[bytes], log: Path) -> None:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if path.exists() and stat.S_ISSOCK(path.stat().st_mode):
            return
        if process.poll() is not None:
            raise RuntimeError(f"ASGI test backend exited ({process.returncode}): {log.read_text(errors='replace')[-4000:]}")
        time.sleep(0.1)
    raise TimeoutError(f"ASGI test backend did not create its Unix socket: {log.read_text(errors='replace')[-4000:]}")


def _wait_tcp(port: int, process: subprocess.Popen[bytes], log: Path) -> None:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"PQ TLS proxy exited ({process.returncode}): {log.read_text(errors='replace')[-4000:]}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"PQ TLS proxy did not listen: {log.read_text(errors='replace')[-4000:]}")


def _backend(config_path: Path) -> int:
    """Run a small Unix-socket ASGI request verifier as the proxy service UID."""
    import hashlib

    from ada_ledger.crypto_policy import (
        CryptoPolicyVerifier,
        TrustedCryptoPolicyKey,
        TrustedTransportObserverKey,
    )
    from ada_ledger.pq_tls_observation import PQTLSObservationVerifier
    from ada_ledger.x509_svid import SpiffeX509SvidVerifier

    config = json.loads(config_path.read_text(encoding="utf-8"))
    policy_pub = base64.urlsafe_b64decode(config["policy_public_key_b64u"] + "=" * ((4 - len(config["policy_public_key_b64u"]) % 4) % 4))
    observer_pub = base64.urlsafe_b64decode(config["observer_public_key_b64u"] + "=" * ((4 - len(config["observer_public_key_b64u"]) % 4) % 4))
    policy_not_before = datetime.fromisoformat(config["policy_key_not_before"])
    policy_not_after = datetime.fromisoformat(config["policy_key_not_after"])
    observer_not_before = datetime.fromisoformat(config["observer_key_not_before"])
    observer_not_after = datetime.fromisoformat(config["observer_key_not_after"])
    policy_key = TrustedCryptoPolicyKey(
        kid=POLICY_KID,
        algorithm="ML-DSA-65",
        issuer=POLICY_ISSUER,
        public_key_bytes=policy_pub,
        not_before=policy_not_before,
        not_after=policy_not_after,
    )
    verified_policy = CryptoPolicyVerifier({POLICY_KID: policy_key}).verify(
        Path(config["policy_jws_file"]).read_text(encoding="ascii").strip(),
        expected_tenant_id=TENANT_ID,
        expected_target_spiffe_id=CLIENT_SPIFFE_ID,
        minimum_epoch=1,
        now=datetime.now(UTC),
    )
    if verified_policy.policy_digest != config["expected_policy_digest"]:
        raise ValueError("ASGI verifier policy digest differs from the proxy bootstrap policy")
    observer_key = TrustedTransportObserverKey(
        kid=OBSERVER_KID,
        tenant_id=TENANT_ID,
        algorithm="ML-DSA-65",
        public_key_bytes=observer_pub,
        not_before=observer_not_before,
        not_after=observer_not_after,
    )
    trust_bundle = Path(config["trust_bundle_file"]).read_bytes()
    peer_verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=trust_bundle,
        trust_domain="example.org",
        allowed_spiffe_ids=(CLIENT_SPIFFE_ID,),
        require_crl=False,
    )
    shared_secret = Path(config["bridge_secret_file"]).read_bytes()
    edge_secret = Path(config["edge_secret_file"]).read_bytes()
    verifier = PQTLSObservationVerifier(
        shared_secret=shared_secret,
        expected_proxy_spiffe_id=SERVER_SPIFFE_ID,
        expected_peer_spiffe_id=CLIENT_SPIFFE_ID,
        expected_policy_digest=verified_policy.policy_digest,
        allowed_groups=("X25519MLKEM768",),
        max_age_ms=5_000,
        peer_chain_verifier=peer_verifier,
        require_peer_chain_verification=True,
        verified_crypto_policy=verified_policy,
        policy_signer_key_id=POLICY_KID,
        policy_signer_algorithm="ML-DSA-65",
        policy_signer_public_key_bytes=policy_pub,
        trusted_observer_keys={OBSERVER_KID: observer_key},
        require_signed_attestation=True,
        # This local process-boundary smoke test uses the verifier's bounded
        # in-memory nonce cache. PostgreSQL atomic replay consumption is covered
        # by the dedicated durable nonce migration/integration tests.
        require_persistent_replay=False,
    )
    socket_path = Path(config["upstream_unix_socket"])
    report_path = Path(config["backend_report_file"])
    report: dict[str, Any] = {"status": "waiting", "requests": 0}

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        status = 403
        response: dict[str, Any] = {"status": "denied"}
        try:
            header_blob = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
            if len(header_blob) > 64 * 1024:
                raise ValueError("headers exceeded test backend limit")
            lines = header_blob[:-4].split(b"\r\n")
            method, target, _version = lines[0].decode("ascii").split(" ", 2)
            headers: list[tuple[bytes, bytes]] = []
            for line in lines[1:]:
                if b":" not in line:
                    continue
                name, value = line.split(b":", 1)
                headers.append((name.strip().lower(), value.strip()))
            edge_values = [value for name, value in headers if name == b"x-adae-edge-authorization"]
            if len(edge_values) != 1 or edge_values[0] != edge_secret:
                raise ValueError("trusted edge-authorization header was absent or incorrect")
            lengths = [value for name, value in headers if name == b"content-length"]
            if len(lengths) != 1:
                raise ValueError("exactly one content-length is required")
            body_length = int(lengths[0])
            if not 0 <= body_length <= 1024 * 1024:
                raise ValueError("invalid content-length")
            body = await asyncio.wait_for(reader.readexactly(body_length), timeout=5)
            parsed = urlsplit(target)
            scope = {
                "type": "http",
                "method": method,
                "path": parsed.path,
                "query_string": parsed.query.encode("ascii"),
                "headers": headers,
            }
            delivered = False

            async def receive() -> dict[str, Any]:
                nonlocal delivered
                if delivered:
                    return {"type": "http.disconnect"}
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}

            verified, replay_receive = await verifier.verify_asgi_request(scope, receive)
            replayed = await replay_receive()
            if replayed.get("body") != body or verified.observer_attestation is None:
                raise ValueError("verified request body or signed observer attestation is missing")
            attestation = verified.observer_attestation
            response = {
                "status": "passed",
                "peer_spiffe_id": verified.peer_spiffe_id,
                "proxy_spiffe_id": verified.proxy_spiffe_id,
                "policy_digest": verified.policy_digest,
                "observer_kid": attestation.observer_kid,
                "observer_tls_version": attestation.tls_version,
                "observer_negotiated_group": attestation.negotiated_group,
                "request_digest": attestation.request_digest,
                "edge_authorization_verified": True,
                "request_body_sha256": "sha256:" + hashlib.sha256(body).hexdigest(),
            }
            status = 200
            report["requests"] += 1
            report["last_verified_request"] = response
            report["status"] = "passed"
            report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        except Exception as exc:  # noqa: BLE001 - fail closed and record every verifier exception
            report["status"] = "failed"
            report["error"] = f"{type(exc).__name__}: {exc}"
            report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
            response = {"status": "denied", "error": "transport observation verification failed"}
        payload = json.dumps(response, sort_keys=True, separators=(",", ":")).encode("utf-8")
        writer.write(
            f"HTTP/1.1 {status} {'OK' if status == 200 else 'Forbidden'}\r\n".encode("ascii")
            + b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + payload
        )
        try:
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def serve() -> None:
        old_umask = os.umask(0o177)
        try:
            server = await asyncio.start_unix_server(handle, path=str(socket_path), limit=64 * 1024)
        finally:
            os.umask(old_umask)
        os.chmod(socket_path, 0o600)
        report["status"] = "ready"
        report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("ASGI_TEST_BACKEND_READY", flush=True)
        async with server:
            await server.serve_forever()

    asyncio.run(serve())
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workload-api-socket", required=True)
    parser.add_argument("--trust-bundle", required=True)
    parser.add_argument("--lab-dir", required=True)
    parser.add_argument("--go-module", required=True)
    parser.add_argument("--json-out", required=True)
    parser.add_argument("--backend-config", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.backend_config:
        return _backend(Path(args.backend_config))
    if os.geteuid() != 0:
        raise SystemExit("Run the live proxy check as root; child services are dropped to distinct SPIRE workload UIDs.")

    lab_dir = Path(args.lab_dir).resolve()
    if not lab_dir.is_dir():
        raise SystemExit(f"SPIRE lab directory does not exist: {lab_dir}")
    socket_path = Path(args.workload_api_socket).resolve()
    trust_bundle_source = Path(args.trust_bundle).resolve()
    module = Path(args.go_module).resolve()
    output = Path(args.json_out).resolve()
    if not trust_bundle_source.is_file() or not socket_path.exists() or not module.is_dir():
        raise SystemExit("SPIRE socket, fresh trust bundle, or Go module path is unavailable")

    test_root = lab_dir / "pq-tls-proxy-live"
    run_dir = test_root / "run"
    test_root.mkdir(mode=0o711, parents=True, exist_ok=True)
    os.chmod(test_root, 0o711)
    run_dir.mkdir(mode=0o700, exist_ok=True)
    os.chown(run_dir, SERVER_UID, SERVER_UID)
    os.chmod(run_dir, 0o700)
    owner_uid = os.stat(test_root).st_uid
    if owner_uid != 0:
        os.chown(test_root, 0, 0)

    # Generate independent, ephemeral policy-authority and observer keys.
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    from ada_ledger.canonical_json import canonicalize_json
    from ada_ledger.crypto_policy import (
        JWS_TYPE,
        CryptoPolicyVerifier,
        TrustedCryptoPolicyKey,
    )

    now = datetime.now(UTC).replace(microsecond=0)
    issued = now - timedelta(seconds=30)
    not_before = issued
    key_not_before = now - timedelta(minutes=5)
    expires = issued + timedelta(minutes=55)
    policy_private = MLDSA65PrivateKey.generate()
    observer_private = MLDSA65PrivateKey.generate()
    policy_public = policy_private.public_key().public_bytes_raw()
    observer_public = observer_private.public_key().public_bytes_raw()
    observer_seed = observer_private.private_bytes_raw()
    if len(observer_seed) != 32 or len(policy_public) != 1952 or len(observer_public) != 1952:
        raise RuntimeError("ML-DSA-65 test key encodings have unexpected sizes")

    signature_purpose = {
        "required_algorithms": ["ML-DSA-65"],
        "allowed_algorithms": ["ML-DSA-65"],
        "legacy_allowed_until": None,
    }
    policy_payload = {
        "schema_version": "adae-crypto-policy/1",
        "policy_id": "adae-live-spire-pq-proxy-policy",
        "issuer": POLICY_ISSUER,
        "tenant_id": TENANT_ID,
        "target_spiffe_id": CLIENT_SPIFFE_ID,
        "epoch": 1,
        "issued_at": _stamp(issued),
        "not_before": _stamp(not_before),
        "expires_at": _stamp(expires),
        "parent_policy_digest": None,
        "purposes": {
            "tls_key_establishment": {
                "allowed_groups": ["X25519MLKEM768"],
                "allow_classical_fallback": False,
            },
            "delegation_signature": signature_purpose,
            "revocation_signature": signature_purpose,
            "evidence_signature": signature_purpose,
        },
    }
    policy_header = {"alg": "ML-DSA-65", "kid": POLICY_KID, "typ": JWS_TYPE}
    protected = _b64u(canonicalize_json(policy_header))
    payload = _b64u(canonicalize_json(policy_payload))
    signing_input = f"{protected}.{payload}".encode("ascii")
    policy_jws = f"{protected}.{payload}.{_b64u(policy_private.sign(signing_input, context=b''))}"
    policy_key = TrustedCryptoPolicyKey(
        kid=POLICY_KID,
        algorithm="ML-DSA-65",
        issuer=POLICY_ISSUER,
        public_key_bytes=policy_public,
        not_before=key_not_before,
        not_after=expires,
    )
    verified_policy = CryptoPolicyVerifier({POLICY_KID: policy_key}).verify(
        policy_jws,
        expected_tenant_id=TENANT_ID,
        expected_target_spiffe_id=CLIENT_SPIFFE_ID,
        minimum_epoch=1,
        now=now,
    )
    if verified_policy.purposes["tls_key_establishment"]["allowed_groups"] != ("X25519MLKEM768",):
        raise RuntimeError("ephemeral live-test policy did not constrain the hybrid TLS group exactly")

    policy_file = test_root / "crypto-policy.jws"
    policy_public_file = test_root / "crypto-policy.pub"
    observer_seed_file = test_root / "observer-mldsa65.seed"
    observer_public_file = test_root / "observer-mldsa65.pub"
    bridge_secret_file = test_root / "pq-bridge.secret"
    edge_secret_file = test_root / "edge-authorization.secret"
    config_file = test_root / "proxy.json"
    backend_config_file = test_root / "backend.json"
    bundle_file = test_root / "peer-trust-bundle.pem"
    upstream_socket = run_dir / "asgi.sock"
    backend_report_file = run_dir / "backend-report.json"
    proxy_log = test_root / "proxy.log"
    backend_log = test_root / "backend.log"

    bridge_secret = secrets.token_bytes(32)
    edge_secret = secrets.token_urlsafe(48).encode("ascii")
    _atomic_write(policy_file, (policy_jws + "\n").encode("ascii"), 0o600)
    _atomic_write(policy_public_file, (_b64u(policy_public) + "\n").encode("ascii"), 0o600)
    _atomic_write(observer_seed_file, observer_seed, 0o400)
    _atomic_write(observer_public_file, (_b64u(observer_public) + "\n").encode("ascii"), 0o600)
    _atomic_write(bridge_secret_file, bridge_secret, 0o400)
    _atomic_write(edge_secret_file, edge_secret, 0o400)
    _atomic_write(bundle_file, trust_bundle_source.read_bytes(), 0o600)

    port = _reserve_port()
    config = {
        "listen_address": f"127.0.0.1:{port}",
        "upstream_unix_socket": str(upstream_socket),
        "spiffe_workload_api_socket": str(socket_path),
        "server_spiffe_id": SERVER_SPIFFE_ID,
        "server_name": "localhost",
        "trust_domain": "example.org",
        "policy_jws_file": str(policy_file),
        "policy_public_key_file": str(policy_public_file),
        "policy_key_id": POLICY_KID,
        "policy_key_algorithm": "ML-DSA-65",
        "policy_key_issuer": POLICY_ISSUER,
        "policy_key_not_before": _stamp(key_not_before),
        "policy_key_not_after": _stamp(expires),
        "policy_key_revoked": False,
        "tenant_id": TENANT_ID,
        "peer_spiffe_id": CLIENT_SPIFFE_ID,
        "minimum_policy_epoch": 1,
        "parent_policy_digest": "",
        "bridge_secret_file": str(bridge_secret_file),
        "observer_key_id": OBSERVER_KID,
        "observer_key_algorithm": "ML-DSA-65",
        "observer_private_key_file": str(observer_seed_file),
        "edge_authorization_secret_file": str(edge_secret_file),
        "policy_max_lifetime_seconds": 3600,
    }
    backend_config = {
        "policy_jws_file": str(policy_file),
        "expected_policy_digest": verified_policy.policy_digest,
        "policy_public_key_b64u": _b64u(policy_public),
        "policy_key_not_before": _stamp(key_not_before),
        "policy_key_not_after": _stamp(expires),
        "observer_public_key_b64u": _b64u(observer_public),
        "observer_key_not_before": _stamp(key_not_before),
        "observer_key_not_after": _stamp(expires),
        "trust_bundle_file": str(bundle_file),
        "bridge_secret_file": str(bridge_secret_file),
        "edge_secret_file": str(edge_secret_file),
        "upstream_unix_socket": str(upstream_socket),
        "backend_report_file": str(backend_report_file),
    }
    _atomic_write(config_file, (json.dumps(config, sort_keys=True) + "\n").encode(), 0o600)
    _atomic_write(backend_config_file, (json.dumps(backend_config, sort_keys=True) + "\n").encode(), 0o600)

    proxy_binary = test_root / "adae-pq-tls-proxy"
    client_binary = test_root / "adae-pq-tls-live-client"
    subprocess.run(["go", "build", "-trimpath", "-o", str(proxy_binary), "./cmd/adae-pq-tls-proxy"], cwd=module, check=True)
    subprocess.run(["go", "build", "-trimpath", "-o", str(client_binary), "./cmd/adae-pq-tls-live-client"], cwd=module, check=True)

    script = Path(__file__).resolve()
    python_path = os.environ.get("PYTHONPATH", "")
    child_env = dict(os.environ)
    child_env["PYTHONPATH"] = python_path or str(Path(__file__).resolve().parents[1] / "src")
    backend_stream = backend_log.open("wb")
    backend = subprocess.Popen(
        ["setpriv", "--reuid", str(SERVER_UID), "--regid", str(SERVER_UID), "--clear-groups",
         sys.executable, str(script), "--workload-api-socket", str(socket_path),
         "--trust-bundle", str(bundle_file), "--lab-dir", str(lab_dir),
         "--go-module", str(module), "--json-out", str(output), "--backend-config", str(backend_config_file)],
        cwd=str(module.parent.parent), env=child_env, stdout=backend_stream, stderr=subprocess.STDOUT,
    )
    proxy_stream = proxy_log.open("wb")
    proxy: subprocess.Popen[bytes] | None = None
    try:
        _wait_socket(upstream_socket, backend, backend_log)
        proxy = subprocess.Popen(
            ["setpriv", "--reuid", str(SERVER_UID), "--regid", str(SERVER_UID), "--clear-groups",
             str(proxy_binary), "--config", str(config_file)],
            cwd=str(test_root), env=child_env, stdout=proxy_stream, stderr=subprocess.STDOUT,
        )
        _wait_tcp(port, proxy, proxy_log)
        client_log = test_root / "client.log"
        with client_log.open("wb") as stream:
            completed = subprocess.run(
                ["setpriv", "--reuid", str(CLIENT_UID), "--regid", str(CLIENT_UID), "--clear-groups",
                 str(client_binary), str(socket_path), str(port)],
                check=False, cwd=str(test_root), env=child_env, stdout=stream, stderr=subprocess.STDOUT, timeout=30,
            )
        if completed.returncode != 0:
            raise RuntimeError(f"live proxy client failed: {client_log.read_text(errors='replace')[-6000:]}\nProxy: {proxy_log.read_text(errors='replace')[-3000:]}\nBackend: {backend_log.read_text(errors='replace')[-3000:]}")
        client_report = json.loads(client_log.read_text(encoding="utf-8").splitlines()[-1])
        # The classical-only client must fail at TLS before it reaches ASGI.
        for _ in range(30):
            if backend_report_file.exists():
                break
            time.sleep(0.1)
        backend_report = json.loads(backend_report_file.read_text(encoding="utf-8"))
        if backend_report.get("status") != "passed" or backend_report.get("requests") != 1:
            raise RuntimeError(f"ASGI did not verify exactly one signed hybrid request: {backend_report}")
        required = {
            "status": "passed",
            "negotiated_group": "X25519MLKEM768",
            "tls_version": "TLSv1.3",
            "classical_fallback_denied": True,
        }
        for key, expected in required.items():
            if client_report.get(key) != expected:
                raise RuntimeError(f"Go client {key} mismatch: expected {expected!r}, got {client_report.get(key)!r}")
        if client_report["asgi_verification"].get("observer_negotiated_group") != "X25519MLKEM768":
            raise RuntimeError("independent ML-DSA observer attestation did not record the hybrid group")
        if client_report["asgi_verification"].get("peer_spiffe_id") != CLIENT_SPIFFE_ID:
            raise RuntimeError("ASGI verifier did not independently validate the exact client SPIFFE ID")
        if client_report["asgi_verification"].get("proxy_spiffe_id") != SERVER_SPIFFE_ID:
            raise RuntimeError("ASGI verifier did not validate the configured proxy SPIFFE ID")

        evidence = {
            "schema_version": "adae.live-spire-pq-tls-proxy.evidence.v1",
            "status": "passed",
            "environment": "disposable local SPIRE 1.16.0 Workload API after CA rollover",
            "server_spiffe_id": SERVER_SPIFFE_ID,
            "client_spiffe_id": CLIENT_SPIFFE_ID,
            "server_process_uid": SERVER_UID,
            "client_process_uid": CLIENT_UID,
            "policy_algorithm": "ML-DSA-65",
            "observer_algorithm": "ML-DSA-65",
            "ephemeral_test_keys_only": True,
            "tls_version": client_report["tls_version"],
            "negotiated_group": client_report["negotiated_group"],
            "observer_attestation_verified_independently": True,
            "peer_svid_chain_verified_independently": True,
            "signed_request_binding_verified": True,
            "edge_authorization_verified": True,
            "classical_only_fallback_denied": True,
            "classical_fallback_error": client_report["classical_fallback_error"],
            "backend": backend_report,
            "client": client_report,
            "limitations": [
                "The ASGI smoke backend uses the bounded in-memory nonce cache; durable PostgreSQL nonce admission is tested separately.",
                "Temporary ML-DSA test keys are not customer or release keys and are not held in KMS/HSM.",
                "This test proves the proxy path in a disposable local SPIRE lab, not FIPS validation or CNSA 2.0 compliance.",
                "SPIRE 1.16.0 Workload API CRLs are empty in this lab; native CRL publication and handshake revocation remain untested.",
            ],
        }
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        os.chmod(output, 0o600)
        print(json.dumps(evidence, sort_keys=True, indent=2))
        return 0
    finally:
        if proxy is not None and proxy.poll() is None:
            proxy.terminate()
            try:
                proxy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy.kill()
                proxy.wait(timeout=5)
        if backend.poll() is None:
            backend.terminate()
            try:
                backend.wait(timeout=5)
            except subprocess.TimeoutExpired:
                backend.kill()
                backend.wait(timeout=5)
        proxy_stream.close()
        backend_stream.close()


if __name__ == "__main__":
    raise SystemExit(main())
