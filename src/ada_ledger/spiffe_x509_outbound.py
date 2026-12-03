from __future__ import annotations

import asyncio
import hashlib
import http.client
import os
import re
import ssl
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Self
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID

from .interop import parse_spiffe_id
from .spiffe_x509_workload_api import (
    SpiffeX509BundleSnapshot,
    SpiffeX509SvidMaterial,
    SpiffeX509WorkloadApiClient,
    SpiffeX509WorkloadApiError,
)
from .x509_crl import X509CrlValidationError, X509CrlVerifier


class SpiffeX509OutboundError(RuntimeError):
    """Outbound SPIFFE mTLS could not be established with the configured peer."""


@dataclass(frozen=True, slots=True)
class SpiffeX509OutboundSnapshot:
    """One immutable client credential, peer trust, and revocation generation."""

    generation: int
    client_spiffe_id: str
    client_certificate_fingerprint: str
    trust_bundle_fingerprints: tuple[str, ...]
    crl_fingerprints: tuple[str, ...]
    ssl_context: ssl.SSLContext
    published_at: float


@dataclass(frozen=True, slots=True)
class SpiffeX509OutboundResponse:
    """Bounded HTTP response plus the peer identity verified before request bytes."""

    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    client_spiffe_id: str
    peer_spiffe_id: str
    peer_certificate_fingerprint: str
    identity_generation: int


class _VerifiedHttpsConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        *,
        context: ssl.SSLContext,
        timeout: float,
        verify_peer: Callable[[bytes], tuple[str, str]],
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._verify_peer = verify_peer
        self.verified_peer: tuple[str, str] | None = None

    def connect(self) -> None:
        super().connect()
        if self.sock is None:
            raise SpiffeX509OutboundError("TLS connection did not expose a peer socket")
        certificate_der = self.sock.getpeercert(binary_form=True)
        if not certificate_der:
            self.close()
            raise SpiffeX509OutboundError("outbound TLS peer did not present a certificate")
        try:
            self.verified_peer = self._verify_peer(certificate_der)
        except Exception:
            self.close()
            raise


class SpiffeX509OutboundClient:
    """A rotating, fail-closed SPIRE-backed outbound HTTPS mTLS client.

    One fresh TLS connection is created for each request. This deliberately
    avoids connection-pool reuse across SVID, trust-bundle, or CRL rotations.
    The TLS handshake validates the chain and DNS name; after the handshake,
    this client independently requires the peer's SPIFFE URI SAN to match the
    exact configured server-workload allowlist before it sends HTTP bytes.

    SPIRE Workload API CRLs are consumed when supplied. An additional CRL
    provider can supply an independently operated, pinned CRL distribution
    feed. If CRL enforcement is enabled, OpenSSL performs chain-wide CRL
    validation and missing/expired CRLs fail the handshake closed.
    """

    def __init__(
        self,
        workload_api_client: SpiffeX509WorkloadApiClient,
        *,
        peer_trust_domain: str,
        allowed_server_spiffe_ids: tuple[str, ...],
        require_server_crl: bool = False,
        additional_crl_provider: Callable[[], tuple[x509.CertificateRevocationList, ...]] | None = None,
        refresh_interval_seconds: float = 5.0,
        connection_timeout_seconds: float = 10.0,
        maximum_response_bytes: int = 4 * 1024 * 1024,
        temporary_directory: str | Path | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(peer_trust_domain, str) or not peer_trust_domain or peer_trust_domain.lower() != peer_trust_domain:
            raise ValueError("peer trust domain must be a non-empty lowercase domain")
        if not allowed_server_spiffe_ids:
            raise ValueError("at least one allowed server SPIFFE ID is required")
        parsed_ids = tuple(parse_spiffe_id(value) for value in allowed_server_spiffe_ids)
        if any(item.trust_domain != peer_trust_domain or not item.path for item in parsed_ids):
            raise ValueError("allowed server SPIFFE IDs must have paths in the configured peer trust domain")
        if len({item.value for item in parsed_ids}) != len(parsed_ids):
            raise ValueError("allowed server SPIFFE IDs must be unique")
        if not isinstance(require_server_crl, bool):
            raise TypeError("require_server_crl must be a boolean")
        if refresh_interval_seconds <= 0 or connection_timeout_seconds <= 0:
            raise ValueError("refresh and connection timeouts must be positive")
        if not 1 <= maximum_response_bytes <= 64 * 1024 * 1024:
            raise ValueError("maximum response size must be between 1 byte and 64 MiB")

        self.workload_api_client = workload_api_client
        self.peer_trust_domain = peer_trust_domain
        self.allowed_server_spiffe_ids = frozenset(item.value for item in parsed_ids)
        self.require_server_crl = require_server_crl
        self.additional_crl_provider = additional_crl_provider
        self._crl_verifier = X509CrlVerifier.from_environment()
        self.refresh_interval_seconds = refresh_interval_seconds
        self.connection_timeout_seconds = connection_timeout_seconds
        self.maximum_response_bytes = maximum_response_bytes
        self.temporary_directory = None if temporary_directory is None else Path(temporary_directory)
        self._monotonic = monotonic
        self._lock = threading.RLock()
        self._snapshot: SpiffeX509OutboundSnapshot | None = None
        self._watch_task: asyncio.Task[None] | None = None
        self._closed = False

    @property
    def snapshot(self) -> SpiffeX509OutboundSnapshot | None:
        with self._lock:
            return self._snapshot

    async def start(self) -> None:
        if self._closed:
            raise SpiffeX509OutboundError("outbound client is closed")
        await self.workload_api_client.start()
        self.refresh_once()
        if self._watch_task is None:
            self._watch_task = asyncio.create_task(self._watch(), name="adae-spiffe-x509-outbound-refresh")

    async def _watch(self) -> None:
        while not self._closed:
            await asyncio.sleep(self.refresh_interval_seconds)
            try:
                self.refresh_once()
            except (SpiffeX509WorkloadApiError, SpiffeX509OutboundError, OSError, ValueError):
                # Retain the last snapshot only while its SVID remains valid.
                # request() calls refresh_once() again and fails closed on stale material.
                continue

    @staticmethod
    def _fingerprint(value: bytes) -> str:
        return hashlib.sha256(value).hexdigest()

    def _current_crls(self, bundle: SpiffeX509BundleSnapshot, svid: SpiffeX509SvidMaterial) -> tuple[x509.CertificateRevocationList, ...]:
        current_crl_snapshot = getattr(
            self.workload_api_client, "get_crls_for_snapshots", None
        )
        if callable(current_crl_snapshot):
            values = list(current_crl_snapshot(bundle, svid))
        else:
            # Compatibility for test doubles and alternate Workload API clients
            # that have not yet implemented complete-snapshot selection.
            values = [*bundle.crls, *svid.crls]
        if self.additional_crl_provider is not None:
            extra = self.additional_crl_provider()
            if not isinstance(extra, tuple) or any(not isinstance(item, x509.CertificateRevocationList) for item in extra):
                raise SpiffeX509OutboundError("additional CRL provider must return a tuple of X.509 CRLs")
            values.extend(extra)
        unique: dict[str, x509.CertificateRevocationList] = {}
        for crl in values:
            encoded = crl.public_bytes(Encoding.DER)
            unique[self._fingerprint(encoded)] = crl
        return tuple(unique.values())

    def _build_client_context(
        self,
        svid: SpiffeX509SvidMaterial,
        roots: tuple[x509.Certificate, ...],
        crls: tuple[x509.CertificateRevocationList, ...],
    ) -> ssl.SSLContext:
        if not roots:
            raise SpiffeX509OutboundError("peer SPIFFE trust bundle is empty")
        if self.require_server_crl and not crls:
            raise SpiffeX509OutboundError("no CRL is available for the required outbound peer-revocation policy")

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        trust_data = b"".join(item.public_bytes(Encoding.PEM) for item in roots)
        crl_data = b"".join(item.public_bytes(Encoding.PEM) for item in crls)
        target = self.temporary_directory
        if target is not None:
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(target, 0o700)
        try:
            with tempfile.TemporaryDirectory(prefix="adae-outbound-svid-", dir=target) as directory:
                os.chmod(directory, 0o700)
                trust_file = Path(directory) / "peer-trust-and-crls.pem"
                certificate_file = Path(directory) / "client-chain.pem"
                key_file = Path(directory) / "client-key.pem"
                trust_file.write_bytes(trust_data + crl_data)
                certificate_file.write_bytes(svid.certificate_chain_pem())
                key_file.write_bytes(svid.private_key_pem())
                trust_file.chmod(0o600)
                certificate_file.chmod(0o600)
                key_file.chmod(0o600)
                context.load_verify_locations(cafile=str(trust_file))
                if crls:
                    required_flag = getattr(ssl, "VERIFY_CRL_CHECK_CHAIN", None)
                    if required_flag is None:
                        raise SpiffeX509OutboundError(
                            "this OpenSSL build does not support chain-wide CRL verification"
                        )
                    context.verify_flags |= required_flag
                elif self.require_server_crl:
                    raise SpiffeX509OutboundError(
                        "chain-wide CRL verification is unavailable"
                    )
                context.load_cert_chain(str(certificate_file), str(key_file))
        except (OSError, ssl.SSLError, ValueError) as exc:
            raise SpiffeX509OutboundError("SPIRE outbound X.509-SVID could not be loaded into the TLS context") from exc
        return context

    def refresh_once(self) -> bool:
        """Atomically publish changed SVID, peer roots, and CRLs; return whether changed."""
        if self._closed:
            raise SpiffeX509OutboundError("outbound client is closed")
        svid = self.workload_api_client.get_svid()
        bundle = self.workload_api_client.get_bundle(self.peer_trust_domain)
        if svid.spiffe_id != self.workload_api_client.spiffe_id:
            raise SpiffeX509OutboundError("SPIRE returned an SVID for a different outbound workload")
        trust_domain_uri = f"spiffe://{self.peer_trust_domain}"
        roots = bundle.bundles.get(trust_domain_uri)
        if not roots:
            raise SpiffeX509OutboundError("peer trust domain is absent from the current SPIFFE bundle snapshot")
        roots = tuple(roots)
        crls = self._current_crls(bundle, svid)
        # Validate CRLs signed directly by a CA in the pinned peer bundle
        # before publishing a new context. OpenSSL performs full chain-wide
        # checking at handshake time for intermediates supplied by the peer.
        try:
            self._crl_verifier.observe_issuers(
                roots, crls=crls, now=datetime.now(UTC), require_crl=False
            )
        except X509CrlValidationError as exc:
            raise SpiffeX509OutboundError(str(exc)) from exc
        client_fingerprint = svid.certificate_chain[0].fingerprint(hashes.SHA256()).hex()
        root_fingerprints = tuple(sorted(item.fingerprint(hashes.SHA256()).hex() for item in roots))
        crl_fingerprints = tuple(sorted(self._fingerprint(item.public_bytes(Encoding.DER)) for item in crls))
        with self._lock:
            current = self._snapshot
            if (
                current is not None
                and current.client_certificate_fingerprint == client_fingerprint
                and current.trust_bundle_fingerprints == root_fingerprints
                and current.crl_fingerprints == crl_fingerprints
            ):
                return False
            context = self._build_client_context(svid, roots, crls)
            generation = 1 if current is None else current.generation + 1
            self._snapshot = SpiffeX509OutboundSnapshot(
                generation=generation,
                client_spiffe_id=svid.spiffe_id,
                client_certificate_fingerprint=client_fingerprint,
                trust_bundle_fingerprints=root_fingerprints,
                crl_fingerprints=crl_fingerprints,
                ssl_context=context,
                published_at=self._monotonic(),
            )
            return True

    def _verify_peer(self, certificate_der: bytes) -> tuple[str, str]:
        try:
            certificate = x509.load_der_x509_certificate(certificate_der)
            now = datetime.now(UTC)
            if now < certificate.not_valid_before_utc or now >= certificate.not_valid_after_utc:
                raise SpiffeX509OutboundError("outbound TLS peer certificate is outside its validity interval")
            if certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise SpiffeX509OutboundError("outbound TLS peer certificate must be an end-entity SVID")
            key_usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
            if not key_usage.digital_signature:
                raise SpiffeX509OutboundError("outbound TLS peer certificate must permit digital signatures")
            extended_usage = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if ExtendedKeyUsageOID.SERVER_AUTH not in extended_usage:
                raise SpiffeX509OutboundError("outbound TLS peer SVID is missing TLS serverAuth EKU")
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            identities = [item for item in san.get_values_for_type(x509.UniformResourceIdentifier) if item.startswith("spiffe://")]
            if len(identities) != 1:
                raise SpiffeX509OutboundError("outbound TLS peer certificate must contain exactly one SPIFFE URI SAN")
            identity = parse_spiffe_id(identities[0])
            if identity.trust_domain != self.peer_trust_domain or identity.value not in self.allowed_server_spiffe_ids:
                raise SpiffeX509OutboundError("outbound TLS peer SPIFFE ID is not in the configured allowlist")
            return identity.value, certificate.fingerprint(hashes.SHA256()).hex()
        except SpiffeX509OutboundError:
            raise
        except (ValueError, TypeError, x509.ExtensionNotFound, x509.DuplicateExtension) as exc:
            raise SpiffeX509OutboundError("outbound TLS peer is not a valid SPIFFE X.509-SVID") from exc

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> SpiffeX509OutboundResponse:
        """Make one HTTPS request; redirects are returned, never followed implicitly."""
        if self._closed:
            raise SpiffeX509OutboundError("outbound client is closed")
        if not isinstance(method, str) or not re.fullmatch(r"[A-Z]{3,10}", method):
            raise ValueError("HTTP method must be an uppercase token")
        if method in {"CONNECT", "TRACE"}:
            raise ValueError("CONNECT and TRACE are not supported by the outbound identity client")
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise ValueError("outbound URL must be an absolute HTTPS URL without userinfo or fragments")
        if body is not None and not isinstance(body, bytes):
            raise TypeError("request body must be bytes or None")
        normalized_headers: dict[str, str] = {}
        for name, value in (headers or {}).items():
            if not isinstance(name, str) or not isinstance(value, str) or "\r" in name + value or "\n" in name + value:
                raise ValueError("HTTP header names and values must be safe strings")
            if name.lower() == "host":
                raise ValueError("Host is controlled by the validated HTTPS URL")
            normalized_headers[name] = value
        if not any(name.lower() == "connection" for name in normalized_headers):
            normalized_headers["Connection"] = "close"

        self.refresh_once()
        snapshot = self.snapshot
        if snapshot is None:
            raise SpiffeX509OutboundError("outbound workload identity has not been initialized")
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        port = parsed.port or 443
        return await asyncio.to_thread(
            self._request_sync,
            snapshot,
            parsed.hostname,
            port,
            method,
            target,
            normalized_headers,
            body,
        )

    def _request_sync(
        self,
        snapshot: SpiffeX509OutboundSnapshot,
        hostname: str,
        port: int,
        method: str,
        target: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> SpiffeX509OutboundResponse:
        connection = _VerifiedHttpsConnection(
            hostname,
            port,
            context=snapshot.ssl_context,
            timeout=self.connection_timeout_seconds,
            verify_peer=self._verify_peer,
        )
        try:
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            content = response.read(self.maximum_response_bytes + 1)
            if len(content) > self.maximum_response_bytes:
                raise SpiffeX509OutboundError("outbound HTTP response exceeded the configured size limit")
            peer = connection.verified_peer
            if peer is None:
                raise SpiffeX509OutboundError("TLS peer identity was not verified before the request")
            return SpiffeX509OutboundResponse(
                status=response.status,
                reason=response.reason,
                headers=tuple(response.getheaders()),
                body=content,
                client_spiffe_id=snapshot.client_spiffe_id,
                peer_spiffe_id=peer[0],
                peer_certificate_fingerprint=peer[1],
                identity_generation=snapshot.generation,
            )
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise SpiffeX509OutboundError("outbound SPIFFE mTLS request failed") from exc
        finally:
            connection.close()

    async def close(self, *, close_workload_api: bool = True) -> None:
        self._closed = True
        task = self._watch_task
        self._watch_task = None
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        with self._lock:
            self._snapshot = None
        if close_workload_api:
            await self.workload_api_client.close()

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None
    ) -> None:
        await self.close()
