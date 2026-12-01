from __future__ import annotations

import ssl
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID

from .interop import InteropCredentialError, SpiffeId, parse_spiffe_id


class SpiffeX509SvidError(InteropCredentialError):
    """A TLS peer did not present the configured SPIFFE X.509-SVID."""


@dataclass(frozen=True)
class VerifiedSpiffeX509Svid:
    """Identity and certificate metadata extracted from a verified TLS peer."""

    spiffe_id: SpiffeId
    serial_number: int
    not_before: datetime
    not_after: datetime
    sha256_fingerprint: str


class SpiffeX509SvidVerifier:
    """Verify a client certificate against a pinned SPIFFE bundle and exact ID.

    The returned SSLContext performs certificate-chain and certificate-validity
    verification during the TLS handshake. `verify_ssl_object` then extracts the
    SPIFFE URI SAN from that exact context's live peer certificate. It deliberately
    accepts no HTTP headers, forwarded identity fields, or arbitrary DER bytes.
    """

    def __init__(
        self,
        *,
        trust_bundle_pem: str | bytes,
        trust_domain: str,
        expected_spiffe_id: str,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        expected = parse_spiffe_id(expected_spiffe_id)
        if expected.trust_domain != trust_domain or not expected.path:
            raise ValueError("expected SPIFFE ID must include a path in the configured trust domain")
        if isinstance(trust_bundle_pem, bytes):
            try:
                trust_bundle_pem = trust_bundle_pem.decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("SPIFFE X.509 trust bundle must be PEM text") from exc
        if not isinstance(trust_bundle_pem, str) or "-----BEGIN CERTIFICATE-----" not in trust_bundle_pem:
            raise ValueError("SPIFFE X.509 trust bundle must contain PEM certificates")
        self.trust_domain = trust_domain
        self.expected_spiffe_id = expected.value
        self._trust_bundle_pem = trust_bundle_pem
        self._clock = clock or (lambda: datetime.now(UTC))
        self._server_context: ssl.SSLContext | None = None

    def create_server_context(
        self,
        *,
        certificate_chain_file: str | Path,
        private_key_file: str | Path,
    ) -> ssl.SSLContext:
        """Create a TLS server context that requires a trusted client certificate."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = False
        context.load_cert_chain(str(certificate_chain_file), str(private_key_file))
        context.load_verify_locations(cadata=self._trust_bundle_pem)
        self._server_context = context
        return context

    def verify_ssl_object(self, ssl_object: Any) -> VerifiedSpiffeX509Svid:
        """Verify the peer on a live TLS connection created by this verifier."""
        context = self._server_context
        if context is None or getattr(ssl_object, "context", None) is not context:
            raise SpiffeX509SvidError("TLS peer was not established by the pinned SPIFFE mTLS context")
        if context.verify_mode != ssl.CERT_REQUIRED:
            raise SpiffeX509SvidError("SPIFFE mTLS context does not require a client certificate")
        try:
            certificate_der = ssl_object.getpeercert(binary_form=True)
        except (AttributeError, ssl.SSLError) as exc:
            raise SpiffeX509SvidError("TLS peer certificate is unavailable") from exc
        if not isinstance(certificate_der, bytes) or not certificate_der:
            raise SpiffeX509SvidError("TLS peer did not present a client certificate")
        return self._verify_leaf_certificate(certificate_der)

    def _verify_leaf_certificate(self, certificate_der: bytes) -> VerifiedSpiffeX509Svid:
        try:
            certificate = x509.load_der_x509_certificate(certificate_der)
            now = self._clock()
            if now.tzinfo is None:
                raise ValueError("clock must return a timezone-aware datetime")
            now = now.astimezone(UTC)
            not_before = certificate.not_valid_before_utc
            not_after = certificate.not_valid_after_utc
            if now < not_before or now >= not_after:
                raise SpiffeX509SvidError("SPIFFE X.509-SVID is outside its validity interval")
            basic_constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
            if basic_constraints.ca:
                raise SpiffeX509SvidError("SPIFFE X.509-SVID leaf certificate must not be a CA")
            key_usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
            if not key_usage.digital_signature:
                raise SpiffeX509SvidError("SPIFFE X.509-SVID must permit digital signatures")
            extended_key_usage = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if ExtendedKeyUsageOID.CLIENT_AUTH not in extended_key_usage:
                raise SpiffeX509SvidError("SPIFFE X.509-SVID must be valid for TLS client authentication")
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            spiffe_uris = [uri for uri in san.get_values_for_type(x509.UniformResourceIdentifier)
                           if uri.startswith("spiffe://")]
            if len(spiffe_uris) != 1:
                raise SpiffeX509SvidError("TLS peer certificate must contain exactly one SPIFFE URI SAN")
            identity = parse_spiffe_id(spiffe_uris[0])
            if identity.trust_domain != self.trust_domain:
                raise SpiffeX509SvidError("TLS peer SPIFFE ID belongs to an untrusted trust domain")
            if identity.value != self.expected_spiffe_id:
                raise SpiffeX509SvidError("TLS peer SPIFFE ID does not match the configured workload")
            fingerprint = certificate.fingerprint(hashes.SHA256())
            return VerifiedSpiffeX509Svid(
                spiffe_id=identity,
                serial_number=certificate.serial_number,
                not_before=not_before,
                not_after=not_after,
                sha256_fingerprint=fingerprint.hex(),
            )
        except SpiffeX509SvidError:
            raise
        except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension) as exc:
            raise SpiffeX509SvidError("TLS peer certificate is not a valid SPIFFE X.509-SVID") from exc
