from __future__ import annotations

import asyncio
import logging
import os
import ssl
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import verification
from cryptography.x509.oid import ExtendedKeyUsageOID

from .interop import parse_spiffe_id
from .spiffe_x509_workload_api import (
    SpiffeX509BundleSnapshot,
    SpiffeX509SvidMaterial,
    SpiffeX509WorkloadApiClient,
    SpiffeX509WorkloadApiError,
)
from .x509_crl import X509CrlFileError, X509CrlValidationError, X509CrlVerifier
from .x509_svid import SpiffeX509SvidError, SpiffeX509SvidVerifier

logger = logging.getLogger(__name__)
MAX_ROUTER_TRUST_ROOTS = 64
MAX_ROUTER_CRLS = 128


@dataclass(frozen=True, slots=True)
class _TlsSnapshot:
    generation: int
    ssl_context: ssl.SSLContext
    peer_verifier: SpiffeX509SvidVerifier
    server_svid: SpiffeX509SvidMaterial
    trust_roots: tuple[x509.Certificate, ...]
    crls: tuple[x509.CertificateRevocationList, ...]
    source_key: tuple[Any, ...]
    published_at: datetime


class _CurrentPeerVerifier:
    """ASGI peer verifier that always reads one current, immutable TLS snapshot."""

    def __init__(self, owner: ReloadableSpiffeTlsContext) -> None:
        self._owner = owner

    @property
    def trust_domain(self) -> str:
        return self._owner.trust_domain

    @property
    def allowed_spiffe_ids(self) -> frozenset[str]:
        return self._owner.allowed_spiffe_ids

    def verify_asgi_tls_scope(self, scope: Any):
        snapshot = self._owner.snapshot
        if snapshot is None:
            raise SpiffeX509SvidError("SPIFFE X.509 trust/identity snapshot is unavailable")
        return snapshot.peer_verifier.verify_asgi_tls_scope(scope)


class ReloadableSpiffeTlsContext:
    """Atomically rotate a server X.509-SVID and mTLS peer trust on new handshakes.

    Anycorn keeps one SSLContext on its TLS listener. This object gives that
    listener a certificate-less SNI router. The router switches each new
    handshake to a fully built immutable SSLContext; it never mutates the
    context used by an in-flight handshake. Requests are separately checked
    against the same current snapshot, so an already-open connection cannot
    continue authorizing a peer after its trust root is removed.

    The server SVID's private key is written only to a mode-0600 temporary file
    under a mode-0700 temporary directory because Python's SSLContext API loads
    certificate/key pairs from file paths. The temporary files are removed
    immediately after OpenSSL has loaded them; the key is never logged.
    """

    def __init__(
        self,
        *,
        trust_domain: str,
        server_spiffe_id: str,
        server_name: str,
        allowed_peer_spiffe_ids: tuple[str, ...],
        poll_interval_seconds: float = 0.2,
        require_server_crl: bool = False,
        require_peer_crl: bool = False,
        additional_crl_provider: Callable[[], tuple[x509.CertificateRevocationList, ...]] | None = None,
        clock: Any = lambda: datetime.now(UTC),
    ) -> None:
        identity = parse_spiffe_id(server_spiffe_id)
        if identity.trust_domain != trust_domain or not identity.path:
            raise ValueError("server SPIFFE ID must include a workload path in the configured trust domain")
        if not isinstance(server_name, str) or not server_name or not server_name.isascii() or server_name != server_name.strip():
            raise ValueError("server_name must be a non-empty ASCII DNS name")
        normalized_server_name = server_name.rstrip(".").lower()
        if not normalized_server_name or any(not part or len(part) > 63 for part in normalized_server_name.split(".")):
            raise ValueError("server_name must be a valid DNS name")
        if any(not (part[0].isalnum() and part[-1].isalnum() and all(char.isalnum() or char == "-" for char in part)) for part in normalized_server_name.split(".")):
            raise ValueError("server_name must be a valid DNS name")
        peers = tuple(parse_spiffe_id(item) for item in allowed_peer_spiffe_ids)
        if not peers or any(not peer.path or peer.trust_domain != trust_domain for peer in peers):
            raise ValueError("allowed client SPIFFE IDs must be workload IDs in the configured trust domain")
        if len({peer.value for peer in peers}) != len(peers):
            raise ValueError("allowed client SPIFFE IDs must be unique")
        if not 0.05 <= poll_interval_seconds <= 5:
            raise ValueError("poll_interval_seconds must be between 0.05 and 5")
        if not isinstance(require_server_crl, bool) or not isinstance(require_peer_crl, bool):
            raise TypeError("CRL policy settings must be booleans")
        if additional_crl_provider is not None and not callable(additional_crl_provider):
            raise TypeError("additional_crl_provider must be callable or None")
        self.trust_domain = trust_domain
        self.server_spiffe_id = identity.value
        self.server_name = normalized_server_name
        self.allowed_spiffe_ids = frozenset(peer.value for peer in peers)
        self.poll_interval_seconds = float(poll_interval_seconds)
        self.require_server_crl = require_server_crl
        self.require_peer_crl = require_peer_crl
        self.additional_crl_provider = additional_crl_provider
        self._clock = clock
        self._crl_verifier = X509CrlVerifier.from_environment()
        self._snapshot: _TlsSnapshot | None = None
        self._router_context: ssl.SSLContext | None = None
        self._router_trust_fingerprints: set[str] = set()
        self._router_crl_fingerprints: set[str] = set()
        self._generation = 0
        self._client: SpiffeX509WorkloadApiClient | Any | None = None
        self._watch_task: asyncio.Task[None] | None = None
        self._closed = True
        self._last_error: str | None = None
        self._peer_verifier = _CurrentPeerVerifier(self)

    @property
    def snapshot(self) -> _TlsSnapshot | None:
        return self._snapshot

    @property
    def peer_verifier(self) -> _CurrentPeerVerifier:
        return self._peer_verifier

    @property
    def last_error(self) -> str | None:
        return self._last_error

    async def start(self, workload_api_client: SpiffeX509WorkloadApiClient | Any) -> None:
        if not self._closed:
            return
        if getattr(workload_api_client, "spiffe_id", None) != self.server_spiffe_id:
            raise SpiffeX509WorkloadApiError("SPIRE X.509 client identity does not match the configured TLS server workload")
        if getattr(workload_api_client, "trust_domain", None) != self.trust_domain:
            raise SpiffeX509WorkloadApiError("SPIRE X.509 client trust domain does not match the TLS listener")
        self._client = workload_api_client
        self._closed = False
        try:
            await self.refresh_once()
            if self._snapshot is None:
                raise SpiffeX509WorkloadApiError("SPIRE did not provide a usable initial TLS server identity")
            self._watch_task = asyncio.create_task(self._watch(), name="adae-spiffe-tls-rotation")
        except Exception:
            self._closed = True
            self._client = None
            raise

    async def _watch(self) -> None:
        while not self._closed:
            await asyncio.sleep(self.poll_interval_seconds)
            try:
                await self.refresh_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - rotation failure must not be hidden
                self._last_error = type(exc).__name__
                logger.error("ADAE SPIFFE TLS rotation failed (%s)", type(exc).__name__)

    @staticmethod
    def _certificate_fingerprints(certificates: tuple[x509.Certificate, ...]) -> tuple[str, ...]:
        return tuple(sorted(cert.fingerprint(hashes.SHA256()).hex() for cert in certificates))

    def _source_key(
        self,
        material: SpiffeX509SvidMaterial,
        bundle: SpiffeX509BundleSnapshot,
        roots: tuple[x509.Certificate, ...],
    ) -> tuple[Any, ...]:
        crls = self._current_crls(bundle, material)
        return (
            self._certificate_fingerprints(material.certificate_chain),
            self._certificate_fingerprints(roots),
            tuple(sorted(crl.fingerprint(hashes.SHA256()).hex() for crl in crls)),
        )

    def _validate_server_svid(
        self,
        material: SpiffeX509SvidMaterial,
        roots: tuple[x509.Certificate, ...],
    ) -> None:
        if material.spiffe_id != self.server_spiffe_id:
            raise SpiffeX509WorkloadApiError("SPIRE supplied a different TLS server SPIFFE identity")
        leaf = material.certificate_chain[0]
        try:
            sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            identities = [
                value for value in sans.get_values_for_type(x509.UniformResourceIdentifier)
                if value.startswith("spiffe://")
            ]
            if identities != [self.server_spiffe_id]:
                raise SpiffeX509WorkloadApiError("TLS server X.509-SVID URI SAN does not match its configured SPIFFE identity")
            dns_names = sans.get_values_for_type(x509.DNSName)
            if self.server_name not in {value.rstrip(".").lower() for value in dns_names}:
                raise SpiffeX509WorkloadApiError("TLS server X.509-SVID does not contain the configured server DNS name")
            if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise SpiffeX509WorkloadApiError("TLS server X.509-SVID leaf must not be a CA")
            usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
            if not usage.digital_signature or usage.key_cert_sign or usage.crl_sign:
                raise SpiffeX509WorkloadApiError("TLS server X.509-SVID has invalid key usage")
            extended = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if ExtendedKeyUsageOID.SERVER_AUTH not in extended or ExtendedKeyUsageOID.CLIENT_AUTH not in extended:
                raise SpiffeX509WorkloadApiError("TLS server X.509-SVID must permit both serverAuth and clientAuth")
            expected_public = leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            actual_public = material.private_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            if expected_public != actual_public:
                raise SpiffeX509WorkloadApiError("TLS server X.509-SVID key does not match its leaf certificate")
            now = self._clock()
            if now.tzinfo is None:
                raise ValueError("clock must return a timezone-aware datetime")
            now = now.astimezone(UTC)
            if now < leaf.not_valid_before_utc or now >= leaf.not_valid_after_utc:
                raise SpiffeX509WorkloadApiError("TLS server X.509-SVID is outside its validity interval")
            path = (
                verification.PolicyBuilder()
                .store(verification.Store(roots))
                .time(now)
                .build_client_verifier()
            )
            path.verify(leaf, list(material.certificate_chain[1:]))
        except SpiffeX509WorkloadApiError:
            raise
        except (ValueError, TypeError, x509.ExtensionNotFound, x509.DuplicateExtension, verification.VerificationError) as exc:
            raise SpiffeX509WorkloadApiError("TLS server X.509-SVID chain, usage or SAN is invalid") from exc

    @staticmethod
    def _write_private_temp_file(directory: str, name: str, content: bytes) -> str:
        path = Path(directory) / name
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            view = memoryview(content)
            while view:
                written = os.write(descriptor, view)
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return str(path)

    def _current_crls(
        self,
        bundle: SpiffeX509BundleSnapshot,
        material: SpiffeX509SvidMaterial,
    ) -> tuple[x509.CertificateRevocationList, ...]:
        assert self._client is not None
        getter = getattr(self._client, "get_crls_for_snapshots", None)
        if callable(getter):
            current = list(getter(bundle, material))
        else:
            current = list(bundle.crls)
        if self.additional_crl_provider is not None:
            try:
                extra = self.additional_crl_provider()
            except X509CrlFileError as exc:
                raise SpiffeX509WorkloadApiError(
                    "configured additional CRL distribution source is unavailable or invalid"
                ) from exc
            if not isinstance(extra, tuple) or any(
                not isinstance(item, x509.CertificateRevocationList) for item in extra
            ):
                raise SpiffeX509WorkloadApiError(
                    "additional CRL provider must return a tuple of X.509 CRLs"
                )
            current.extend(extra)
        unique = {
            item.fingerprint(hashes.SHA256()): item for item in current
        }
        return tuple(unique.values())

    def _build_ssl_context(
        self,
        material: SpiffeX509SvidMaterial,
        roots: tuple[x509.Certificate, ...],
        crls: tuple[x509.CertificateRevocationList, ...],
        *,
        ciphers: str,
        alpn_protocols: tuple[str, ...],
    ) -> ssl.SSLContext:
        if self.require_peer_crl and not crls:
            raise SpiffeX509WorkloadApiError(
                "no current CRL is available for the required inbound peer-revocation policy"
            )
        root_pem = b"".join(cert.public_bytes(Encoding.PEM) for cert in roots)
        crl_pem = b"".join(crl.public_bytes(Encoding.PEM) for crl in crls)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.options |= ssl.OP_NO_COMPRESSION | getattr(ssl, "OP_NO_TICKET", 0)
        context.set_ciphers(ciphers)
        context.set_alpn_protocols(list(alpn_protocols))
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = False
        with tempfile.TemporaryDirectory(prefix="adae-spiffe-trust-") as trust_directory:
            trust_path = self._write_private_temp_file(
                trust_directory, "peer-trust-and-crls.pem", root_pem + crl_pem
            )
            context.load_verify_locations(cafile=trust_path)
        if crls or self.require_peer_crl:
            required_flag = getattr(ssl, "VERIFY_CRL_CHECK_CHAIN", None)
            if required_flag is None:
                raise SpiffeX509WorkloadApiError(
                    "this OpenSSL build does not support chain-wide CRL verification"
                )
            context.verify_flags |= required_flag
        if hasattr(context, "num_tickets"):
            context.num_tickets = 0
        # The PKCS#8 key is exposed only to this short-lived, private directory.
        with tempfile.TemporaryDirectory(prefix="adae-spiffe-tls-") as directory:
            os.chmod(directory, 0o700)
            chain_path = self._write_private_temp_file(directory, "server-chain.pem", material.certificate_chain_pem())
            key_path = self._write_private_temp_file(directory, "server-key.pem", material.private_key_pem())
            context.load_cert_chain(chain_path, key_path)
        return context

    def _build_snapshot(
        self,
        material: SpiffeX509SvidMaterial,
        bundle: SpiffeX509BundleSnapshot,
        roots: tuple[x509.Certificate, ...],
        source_key: tuple[Any, ...],
        *,
        ciphers: str,
        alpn_protocols: tuple[str, ...],
    ) -> _TlsSnapshot:
        self._validate_server_svid(material, roots)
        assert self._client is not None
        crls = self._current_crls(bundle, material)
        try:
            server_revoked = self._crl_verifier.verify_chain(
                tuple(material.certificate_chain),
                trust_roots=roots,
                crls=crls,
                now=self._clock(),
                require_crl=self.require_server_crl,
            )
            self._crl_verifier.observe_issuers(
                roots, crls=crls, now=self._clock(), require_crl=False
            )
        except X509CrlValidationError as exc:
            raise SpiffeX509WorkloadApiError(
                "current CRL set failed issuer, signature, freshness, anti-rollback, or server-SVID validation"
            ) from exc
        if server_revoked:
            raise SpiffeX509WorkloadApiError(
                "the current TLS server X.509-SVID is listed as revoked in the accepted CRL set"
            )
        peer_bundle_pem = b"".join(cert.public_bytes(Encoding.PEM) for cert in roots)
        peer_verifier = SpiffeX509SvidVerifier(
            trust_bundle_pem=peer_bundle_pem,
            trust_domain=self.trust_domain,
            allowed_spiffe_ids=tuple(sorted(self.allowed_spiffe_ids)),
            crls=crls,
            require_crl=self.require_peer_crl,
            clock=self._clock,
            crl_verifier=self._crl_verifier,
        )
        ssl_context = self._build_ssl_context(
            material, roots, crls, ciphers=ciphers, alpn_protocols=alpn_protocols,
        )
        return _TlsSnapshot(
            generation=self._generation + 1,
            ssl_context=ssl_context,
            peer_verifier=peer_verifier,
            server_svid=material,
            trust_roots=roots,
            crls=crls,
            source_key=source_key,
            published_at=self._clock().astimezone(UTC),
        )

    def _extend_router_trust(
        self,
        roots: tuple[x509.Certificate, ...],
        crls: tuple[x509.CertificateRevocationList, ...],
    ) -> None:
        router = self._router_context
        if router is None:
            return
        additions = [
            cert for cert in roots
            if cert.fingerprint(hashes.SHA256()).hex() not in self._router_trust_fingerprints
        ]
        crl_additions = [
            crl for crl in crls
            if crl.fingerprint(hashes.SHA256()).hex() not in self._router_crl_fingerprints
        ]
        if len(self._router_trust_fingerprints) + len(additions) > MAX_ROUTER_TRUST_ROOTS:
            raise SpiffeX509WorkloadApiError(
                "SNI listener trust-hint set reached its 64-root limit; perform a controlled listener restart"
            )
        if len(self._router_crl_fingerprints) + len(crl_additions) > MAX_ROUTER_CRLS:
            raise SpiffeX509WorkloadApiError(
                "SNI listener CRL set reached its 128-list limit; perform a controlled listener restart"
            )
        if not additions and not crl_additions:
            return
        pem = b"".join(cert.public_bytes(Encoding.PEM) for cert in additions)
        pem += b"".join(crl.public_bytes(Encoding.PEM) for crl in crl_additions)
        with tempfile.TemporaryDirectory(prefix="adae-spiffe-router-trust-") as trust_directory:
            trust_path = self._write_private_temp_file(
                trust_directory, "additional-trust-and-crls.pem", pem
            )
            router.load_verify_locations(cafile=trust_path)
        if crl_additions or self.require_peer_crl:
            required_flag = getattr(ssl, "VERIFY_CRL_CHECK_CHAIN", None)
            if required_flag is None:
                raise SpiffeX509WorkloadApiError(
                    "this OpenSSL build does not support chain-wide CRL verification"
                )
            router.verify_flags |= required_flag
        self._router_trust_fingerprints.update(
            cert.fingerprint(hashes.SHA256()).hex() for cert in additions
        )
        self._router_crl_fingerprints.update(
            crl.fingerprint(hashes.SHA256()).hex() for crl in crl_additions
        )

    async def refresh_once(self, *, ciphers: str = "ECDHE+AESGCM", alpn_protocols: tuple[str, ...] = ("h2", "http/1.1")) -> bool:
        client = self._client
        if client is None:
            raise SpiffeX509WorkloadApiError("SPIFFE TLS rotation has no Workload API client")
        try:
            bundle = client.get_bundle(self.trust_domain)
            material = client.get_svid()
        except SpiffeX509WorkloadApiError as exc:
            # A redacted, expired or unavailable source invalidates the current
            # listener identity. A prior private key is never retained here.
            self._last_error = type(exc).__name__
            self._snapshot = None
            raise SpiffeX509WorkloadApiError("no safe current SPIFFE TLS identity snapshot is available") from exc
        roots = bundle.bundles[f"spiffe://{self.trust_domain}"]
        if self._certificate_fingerprints(material.trust_bundle) != self._certificate_fingerprints(roots):
            self._snapshot = None
            self._last_error = "BundleGenerationMismatch"
            raise SpiffeX509WorkloadApiError("SPIRE X.509-SVID and X.509-bundle streams are not on the same snapshot")
        source_key = self._source_key(material, bundle, roots)
        current = self._snapshot
        if current is not None and current.source_key == source_key:
            self._last_error = None
            return True
        try:
            candidate = self._build_snapshot(
                material, bundle, roots, source_key,
                ciphers=ciphers, alpn_protocols=alpn_protocols,
            )
        except (SpiffeX509WorkloadApiError, SpiffeX509SvidError, ValueError, TypeError, OSError, ssl.SSLError) as exc:
            self._last_error = type(exc).__name__
            # Roll back only the *server certificate* if it remains valid under
            # the newest trust roots and CRLs. The peer verifier is always built
            # from the newest trust snapshot; removed roots are never restored.
            if current is not None:
                rollback_key = self._source_key(current.server_svid, bundle, roots)
                try:
                    rollback = self._build_snapshot(
                        current.server_svid, bundle, roots, rollback_key,
                        ciphers=ciphers, alpn_protocols=alpn_protocols,
                    )
                except (SpiffeX509WorkloadApiError, SpiffeX509SvidError, ValueError, TypeError, OSError, ssl.SSLError):
                    self._snapshot = None
                    raise SpiffeX509WorkloadApiError("new SPIRE TLS identity failed and the last-known-good identity is no longer trusted") from exc
                try:
                    self._extend_router_trust(rollback.trust_roots, rollback.crls)
                except SpiffeX509WorkloadApiError as trust_exc:
                    self._snapshot = None
                    self._last_error = type(trust_exc).__name__
                    raise SpiffeX509WorkloadApiError("TLS listener trust-hint capacity exhausted; listener is fail-closed") from trust_exc
                self._generation += 1
                self._snapshot = rollback
                return False
            self._snapshot = None
            raise SpiffeX509WorkloadApiError("SPIRE TLS identity could not be loaded") from exc
        try:
            self._extend_router_trust(candidate.trust_roots, candidate.crls)
        except SpiffeX509WorkloadApiError as exc:
            self._snapshot = None
            self._last_error = type(exc).__name__
            raise SpiffeX509WorkloadApiError("TLS listener trust-hint capacity exhausted; listener is fail-closed") from exc
        self._generation += 1
        self._snapshot = candidate
        self._last_error = None
        return True

    def create_router_context(
        self,
        *,
        ciphers: str = "ECDHE+AESGCM",
        alpn_protocols: tuple[str, ...] = ("h2", "http/1.1"),
    ) -> ssl.SSLContext:
        """Build the certificate-less Anycorn listener context with per-handshake SNI selection."""
        if self._snapshot is None:
            raise SpiffeX509WorkloadApiError("cannot start the TLS listener without a valid SPIRE X.509 snapshot")
        router = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        router.minimum_version = ssl.TLSVersion.TLSv1_2
        router.options |= ssl.OP_NO_COMPRESSION | getattr(ssl, "OP_NO_TICKET", 0)
        # The router context must itself request a client certificate. The SNI
        # callback swaps to a per-generation context before certificate
        # verification, but TLS stacks do not necessarily re-evaluate whether
        # to send CertificateRequest after ClientHello.
        router.verify_mode = ssl.CERT_REQUIRED
        router.check_hostname = False
        router.set_ciphers(ciphers)
        router.set_alpn_protocols(list(alpn_protocols))
        initial_roots = self._snapshot.trust_roots
        root_pem = b"".join(cert.public_bytes(Encoding.PEM) for cert in initial_roots)
        crl_pem = b"".join(crl.public_bytes(Encoding.PEM) for crl in self._snapshot.crls)
        with tempfile.TemporaryDirectory(prefix="adae-spiffe-router-initial-") as trust_directory:
            trust_path = self._write_private_temp_file(
                trust_directory, "initial-trust-and-crls.pem", root_pem + crl_pem
            )
            router.load_verify_locations(cafile=trust_path)
        if self._snapshot.crls or self.require_peer_crl:
            required_flag = getattr(ssl, "VERIFY_CRL_CHECK_CHAIN", None)
            if required_flag is None:
                raise SpiffeX509WorkloadApiError(
                    "this OpenSSL build does not support chain-wide CRL verification"
                )
            router.verify_flags |= required_flag
        self._router_trust_fingerprints = {
            cert.fingerprint(hashes.SHA256()).hex() for cert in initial_roots
        }
        self._router_crl_fingerprints = {
            crl.fingerprint(hashes.SHA256()).hex() for crl in self._snapshot.crls
        }
        self._router_context = router
        if hasattr(router, "num_tickets"):
            router.num_tickets = 0

        def select_snapshot(ssl_object: Any, server_name: str | None, initial_context: ssl.SSLContext):
            del initial_context
            snapshot = self._snapshot
            if (
                not server_name
                or server_name.rstrip(".").lower() != self.server_name
                or snapshot is None
                or self._closed
            ):
                return ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE
            # SSLObject.context is designed to support context selection during
            # the ClientHello callback. The selected context owns both the leaf
            # certificate and its exact peer trust store.
            ssl_object.context = snapshot.ssl_context
            return None

        router.set_servername_callback(select_snapshot)
        return router

    async def close(self) -> None:
        self._closed = True
        task = self._watch_task
        self._watch_task = None
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        self._snapshot = None
        self._router_context = None
        self._router_trust_fingerprints.clear()
        self._client = None


class SpiffeTlsRouterConfigMixin:
    """Small helper for Anycorn Config subclasses that use this SNI router."""

    def __init__(self, app: Any, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._adae_app = app

    @property
    def ssl_enabled(self) -> bool:
        return True

    def create_ssl_context(self) -> ssl.SSLContext:
        return self._adae_app.create_tls_router_context(self)
