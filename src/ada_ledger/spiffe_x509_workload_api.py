from __future__ import annotations

import asyncio
import copy
import stat
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    padding,
    rsa,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import verification
from cryptography.x509.oid import ExtendedKeyUsageOID

from .interop import parse_spiffe_id
from .x509_crl import X509CrlValidationError, X509CrlVerifier


class SpiffeX509WorkloadApiError(RuntimeError):
    """The SPIFFE Workload API X.509 profile is unavailable or invalid."""


@dataclass(frozen=True, slots=True)
class SpiffeX509BundleSnapshot:
    """One complete, immutable Workload API X.509 bundle/CRL snapshot."""

    bundles: Mapping[str, tuple[x509.Certificate, ...]]
    crls: tuple[x509.CertificateRevocationList, ...]
    generation: int
    received_at: float


@dataclass(frozen=True, slots=True)
class SpiffeX509SvidMaterial:
    """A selected X.509-SVID and its private key from one API stream update."""

    spiffe_id: str
    certificate_chain: tuple[x509.Certificate, ...]
    private_key: Any
    trust_bundle: tuple[x509.Certificate, ...]
    crls: tuple[x509.CertificateRevocationList, ...]
    hint: str
    generation: int
    received_at: float

    def certificate_chain_pem(self) -> bytes:
        return b"".join(cert.public_bytes(Encoding.PEM) for cert in self.certificate_chain)

    def private_key_pem(self) -> bytes:
        return self.private_key.private_bytes(
            Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )


def _read_der_sequence(data: bytes, *, maximum_items: int, maximum_bytes: int) -> tuple[bytes, ...]:
    """Split concatenated DER SEQUENCE objects without accepting BER ambiguity."""
    if not isinstance(data, bytes) or not data or len(data) > maximum_bytes:
        raise SpiffeX509WorkloadApiError("SPIFFE X.509 DER material has an invalid size")
    result: list[bytes] = []
    offset = 0
    while offset < len(data):
        start = offset
        if data[offset] != 0x30:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 DER object must use the SEQUENCE tag")
        offset += 1
        if offset >= len(data):
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 DER length is truncated")
        first_length = data[offset]
        offset += 1
        if first_length < 0x80:
            content_length = first_length
        else:
            octets = first_length & 0x7F
            if octets == 0 or octets > 4 or offset + octets > len(data):
                raise SpiffeX509WorkloadApiError("SPIFFE X.509 DER length is invalid")
            if data[offset] == 0:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509 DER length is not minimally encoded")
            content_length = int.from_bytes(data[offset:offset + octets], "big")
            offset += octets
            if content_length < 0x80:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509 DER length is not minimally encoded")
        end = offset + content_length
        if end > len(data) or end <= start:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 DER object is truncated")
        result.append(data[start:end])
        if len(result) > maximum_items:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 DER material contains too many objects")
        offset = end
    return tuple(result)


def _load_certificates(data: bytes, *, label: str, maximum_items: int = 16) -> tuple[x509.Certificate, ...]:
    try:
        return tuple(x509.load_der_x509_certificate(item) for item in _read_der_sequence(
            data, maximum_items=maximum_items, maximum_bytes=512 * 1024
        ))
    except SpiffeX509WorkloadApiError:
        raise
    except (ValueError, TypeError) as exc:
        raise SpiffeX509WorkloadApiError(f"{label} contains an invalid DER certificate") from exc


def _verify_crl_signature(crl: x509.CertificateRevocationList, issuer: x509.Certificate) -> None:
    public_key = issuer.public_key()
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(crl.signature, crl.tbs_certlist_bytes, padding.PKCS1v15(), crl.signature_hash_algorithm)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(crl.signature, crl.tbs_certlist_bytes, ec.ECDSA(crl.signature_hash_algorithm))
        elif isinstance(public_key, dsa.DSAPublicKey):
            public_key.verify(crl.signature, crl.tbs_certlist_bytes, crl.signature_hash_algorithm)
        elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            public_key.verify(crl.signature, crl.tbs_certlist_bytes)
        else:
            raise SpiffeX509WorkloadApiError("SPIFFE CRL uses an unsupported issuer key type")
    except SpiffeX509WorkloadApiError:
        raise
    except Exception as exc:
        raise SpiffeX509WorkloadApiError("SPIFFE CRL signature does not verify against its issuer") from exc


def _parse_crls(values: Any) -> tuple[x509.CertificateRevocationList, ...]:
    if isinstance(values, (str, bytes)) or values is None:
        raise SpiffeX509WorkloadApiError("SPIFFE CRL set has an invalid shape or size")
    try:
        items = tuple(values)
    except TypeError as exc:
        raise SpiffeX509WorkloadApiError("SPIFFE CRL set has an invalid shape or size") from exc
    if len(items) > 128:
        raise SpiffeX509WorkloadApiError("SPIFFE CRL set has an invalid shape or size")
    parsed: list[x509.CertificateRevocationList] = []
    seen: set[bytes] = set()
    for raw in items:
        if not isinstance(raw, bytes) or not raw or len(raw) > 512 * 1024:
            raise SpiffeX509WorkloadApiError("SPIFFE CRL entry has an invalid size")
        try:
            crl = x509.load_der_x509_crl(raw)
        except (ValueError, TypeError) as exc:
            raise SpiffeX509WorkloadApiError("SPIFFE CRL entry is not valid DER") from exc
        fingerprint = crl.fingerprint(hashes.SHA256())
        if fingerprint in seen:
            raise SpiffeX509WorkloadApiError("SPIFFE CRL snapshot contains duplicate lists")
        seen.add(fingerprint)
        parsed.append(crl)
    return tuple(parsed)


def _validate_ca_bundle_map(bundle_map: Any) -> dict[str, tuple[x509.Certificate, ...]]:
    if not isinstance(bundle_map, Mapping) or not bundle_map:
        raise SpiffeX509WorkloadApiError("SPIFFE Workload API returned an empty X.509 bundle snapshot")
    parsed_map: dict[str, tuple[x509.Certificate, ...]] = {}
    for domain_id, raw_bundle in bundle_map.items():
        if not isinstance(domain_id, str):
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 bundle map contains an invalid trust-domain key")
        try:
            identity = parse_spiffe_id(domain_id)
        except ValueError as exc:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 bundle map contains an invalid trust-domain ID") from exc
        if identity.path:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 bundle map key must identify a trust domain")
        certs = _load_certificates(raw_bundle, label="SPIFFE X.509 trust bundle")
        if not certs:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 trust bundle is empty")
        fingerprints: set[bytes] = set()
        for cert in certs:
            try:
                if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                    raise SpiffeX509WorkloadApiError("SPIFFE X.509 trust bundle contains a non-CA certificate")
                if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
                    raise SpiffeX509WorkloadApiError("SPIFFE X.509 trust anchor does not permit certificate signing")
            except x509.ExtensionNotFound as exc:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509 trust anchor is missing CA constraints or key usage") from exc
            fingerprint = cert.fingerprint(hashes.SHA256())
            if fingerprint in fingerprints:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509 trust bundle contains duplicate certificates")
            fingerprints.add(fingerprint)
        parsed_map[identity.value] = certs
    return parsed_map


class SpiffeX509WorkloadApiClient:
    """Streaming SPIFFE X.509-SVID and bundle client over a local Unix socket.

    Every received response replaces its entire prior snapshot. Stream loss does
    not preserve permission-redacted identities or bundles indefinitely: readers
    fail closed once the last accepted update exceeds the configured freshness
    limit. The private key remains in memory and is never written by this class.
    """

    def __init__(
        self,
        *,
        socket_path: str | Path,
        spiffe_id: str,
        bundle_max_age_seconds: float = 30.0,
        rpc_timeout_seconds: float = 5.0,
        reconnect_min_seconds: float = 0.25,
        reconnect_max_seconds: float = 5.0,
        monotonic: Any = time.monotonic,
        clock: Any = lambda: datetime.now(UTC),
    ) -> None:
        identity = parse_spiffe_id(spiffe_id)
        if not identity.path:
            raise ValueError("configured X.509-SVID ID must include a workload path")
        if not isinstance(bundle_max_age_seconds, (int, float)) or isinstance(bundle_max_age_seconds, bool) or not 0.1 <= bundle_max_age_seconds <= 300:
            raise ValueError("bundle_max_age_seconds must be between 0.1 and 300 seconds")
        if not isinstance(rpc_timeout_seconds, (int, float)) or isinstance(rpc_timeout_seconds, bool) or not 0.1 <= rpc_timeout_seconds <= 30:
            raise ValueError("rpc_timeout_seconds must be between 0.1 and 30 seconds")
        if not 0.05 <= reconnect_min_seconds <= reconnect_max_seconds <= 30:
            raise ValueError("reconnect bounds must satisfy 0.05 <= min <= max <= 30")
        path = Path(socket_path)
        if not path.is_absolute():
            raise ValueError("SPIFFE Workload API socket path must be absolute")
        self.socket_path = path
        self.spiffe_id = identity.value
        self.trust_domain = identity.trust_domain
        self.bundle_max_age_seconds = float(bundle_max_age_seconds)
        self.rpc_timeout_seconds = float(rpc_timeout_seconds)
        self.reconnect_min_seconds = float(reconnect_min_seconds)
        self.reconnect_max_seconds = float(reconnect_max_seconds)
        self._monotonic = monotonic
        self._clock = clock
        self._channel: Any | None = None
        self._stub: Any | None = None
        self._bundle_task: asyncio.Task[None] | None = None
        self._svid_task: asyncio.Task[None] | None = None
        self._bundle_ready = asyncio.Event()
        self._svid_ready = asyncio.Event()
        self._snapshot: SpiffeX509BundleSnapshot | None = None
        self._svid: SpiffeX509SvidMaterial | None = None
        self._bundle_generation = 0
        self._svid_generation = 0
        self._closed = True
        self._last_stream_errors: dict[str, str] = {}
        self._crl_verifier = X509CrlVerifier.from_environment()
        self._bundle_stream_active = False
        self._svid_stream_active = False
        self._bundle_disconnected_at: float | None = None
        self._svid_disconnected_at: float | None = None

    async def start(self) -> None:
        if not self._closed:
            return
        try:
            import grpc

            from ._spiffe_proto import workloadapi_pb2_grpc
        except ImportError as exc:  # pragma: no cover - missing optional dependency
            raise SpiffeX509WorkloadApiError("install ADAE with the [spire] extra to use the SPIFFE Workload API") from exc
        try:
            info = self.socket_path.lstat()
        except OSError as exc:
            raise SpiffeX509WorkloadApiError("SPIFFE Workload API Unix socket is unavailable") from exc
        if not stat.S_ISSOCK(info.st_mode):
            raise SpiffeX509WorkloadApiError("SPIFFE Workload API endpoint must be a Unix-domain socket")
        self._closed = False
        try:
            self._channel = grpc.aio.insecure_channel(f"unix://{self.socket_path}")
            self._stub = workloadapi_pb2_grpc.SpiffeWorkloadAPIStub(self._channel)
            self._bundle_task = asyncio.create_task(self._watch_bundles(), name="adae-spiffe-x509-bundles")
            self._svid_task = asyncio.create_task(self._watch_svids(), name="adae-spiffe-x509-svid")
            await asyncio.wait_for(
                asyncio.gather(self._bundle_ready.wait(), self._svid_ready.wait()),
                timeout=self.rpc_timeout_seconds,
            )
            self.get_bundle(self.trust_domain)
            self.get_svid()
        except Exception as exc:
            await self.close()
            if isinstance(exc, SpiffeX509WorkloadApiError):
                raise
            raise SpiffeX509WorkloadApiError("SPIFFE Workload API did not provide fresh X.509 identity material") from exc

    async def _watch_bundles(self) -> None:
        from ._spiffe_proto import workloadapi_pb2

        delay = self.reconnect_min_seconds
        while not self._closed and self._stub is not None:
            self._bundle_stream_active = False
            self._bundle_disconnected_at = self._monotonic()
            try:
                call = self._stub.FetchX509Bundles(
                    workloadapi_pb2.X509BundlesRequest(),
                    metadata=(("workload.spiffe.io", "true"),),
                )
                async for response in call:
                    try:
                        self._accept_bundle_snapshot(response)
                    except Exception:
                        # A malformed full replacement is not permission to
                        # continue using an older trust snapshot.
                        self._snapshot = None
                        raise
                    delay = self.reconnect_min_seconds
                self._bundle_stream_active = False
                if not self._closed:
                    raise SpiffeX509WorkloadApiError("SPIFFE Workload API X.509 bundle stream ended")
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - stale snapshots are bounded by reader freshness checks
                self._bundle_stream_active = False
                self._bundle_disconnected_at = self._monotonic()
                if self._is_permission_denied(exc):
                    # SPIFFE says stop using all previously supplied bundles on
                    # PermissionDenied; do not apply the ordinary reconnect grace.
                    self._snapshot = None
                self._last_stream_errors["bundles"] = type(exc).__name__
                if self._closed:
                    return
                await asyncio.sleep(delay)
                delay = min(self.reconnect_max_seconds, delay * 2)

    async def _watch_svids(self) -> None:
        from ._spiffe_proto import workloadapi_pb2

        delay = self.reconnect_min_seconds
        while not self._closed and self._stub is not None:
            self._svid_stream_active = False
            self._svid_disconnected_at = self._monotonic()
            try:
                call = self._stub.FetchX509SVID(
                    workloadapi_pb2.X509SVIDRequest(),
                    metadata=(("workload.spiffe.io", "true"),),
                )
                async for response in call:
                    try:
                        self._accept_svid_snapshot(response)
                    except Exception:
                        # Never keep a previous private key after a malformed
                        # or untrusted replacement message.
                        self._svid = None
                        raise
                    delay = self.reconnect_min_seconds
                self._svid_stream_active = False
                if not self._closed:
                    raise SpiffeX509WorkloadApiError("SPIFFE Workload API X.509-SVID stream ended")
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - revoked/redacted identities are not retained after max age
                self._svid_stream_active = False
                self._svid_disconnected_at = self._monotonic()
                if self._is_permission_denied(exc):
                    # PermissionDenied means this caller is no longer entitled
                    # to any X.509-SVID from this stream. Erase the old private key.
                    self._svid = None
                self._last_stream_errors["svid"] = type(exc).__name__
                if self._closed:
                    return
                await asyncio.sleep(delay)
                delay = min(self.reconnect_max_seconds, delay * 2)

    @staticmethod
    def _is_permission_denied(exc: Exception) -> bool:
        try:
            import grpc

            return exc.code() == grpc.StatusCode.PERMISSION_DENIED
        except (AttributeError, ImportError, TypeError):
            return False

    def _accept_bundle_snapshot(self, response: Any) -> None:
        bundles = _validate_ca_bundle_map(getattr(response, "bundles", None))
        if f"spiffe://{self.trust_domain}" not in bundles:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 snapshot is missing the configured trust domain")
        crls = _parse_crls(getattr(response, "crl", None))
        self._bundle_generation += 1
        self._snapshot = SpiffeX509BundleSnapshot(
            bundles=copy.deepcopy(bundles), crls=crls,
            generation=self._bundle_generation, received_at=self._monotonic(),
        )
        self._last_stream_errors.pop("bundles", None)
        self._bundle_stream_active = True
        self._bundle_disconnected_at = None
        self._bundle_ready.set()

    def _accept_svid_snapshot(self, response: Any) -> None:
        entries = tuple(getattr(response, "svids", ()))
        hints = [entry.hint for entry in entries if getattr(entry, "hint", "")]
        if len(hints) != len(set(hints)):
            raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID snapshot contains duplicate non-empty hints")
        matches = [entry for entry in entries if getattr(entry, "spiffe_id", None) == self.spiffe_id]
        if len(matches) > 1:
            raise SpiffeX509WorkloadApiError("SPIFFE Workload API returned duplicate SVIDs for the configured workload")
        if not matches:
            # A complete response that redacts the configured identity revokes
            # our local copy immediately; do not continue using the old key.
            self._svid = None
            self._svid_generation += 1
            self._svid_stream_active = True
            self._svid_disconnected_at = None
            self._svid_ready.set()
            return
        entry = matches[0]
        if not entry.x509_svid or not entry.x509_svid_key or not entry.bundle:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID response omitted mandatory identity material")
        chain = _load_certificates(entry.x509_svid, label="SPIFFE X.509-SVID chain")
        bundle = _load_certificates(entry.bundle, label="SPIFFE X.509-SVID trust bundle")
        if not chain or not bundle:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID chain or trust bundle is empty")
        try:
            private_key = serialization.load_der_private_key(entry.x509_svid_key, password=None)
        except (ValueError, TypeError) as exc:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID private key is not unencrypted PKCS#8 DER") from exc
        leaf = chain[0]
        try:
            cert_spiffe = [
                item for item in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
                if item.startswith("spiffe://")
            ]
            if cert_spiffe != [self.spiffe_id]:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID certificate identity does not match its response SPIFFE ID")
            if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID leaf certificate must not be a CA")
            if not leaf.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID must permit digital signatures")
            extended = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if (
                ExtendedKeyUsageOID.CLIENT_AUTH not in extended
                or ExtendedKeyUsageOID.SERVER_AUTH not in extended
            ):
                raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID must permit both TLS client and server authentication")
            for root in bundle:
                if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                    raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID bundle contains a non-CA certificate")
                if not root.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
                    raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID bundle anchor does not permit certificate signing")
            now = self._clock()
            if now.tzinfo is None:
                raise ValueError("clock must return timezone-aware datetime")
            now = now.astimezone(UTC)
            path_verifier = (
                verification.PolicyBuilder()
                .store(verification.Store(bundle))
                .time(now)
                .build_client_verifier()
            )
            path_verifier.verify(leaf, list(chain[1:]))
            expected_public = leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            actual_public = private_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            if expected_public != actual_public:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID private key does not match its leaf certificate")
            if now < leaf.not_valid_before_utc or now >= leaf.not_valid_after_utc:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID is outside its validity interval")
        except SpiffeX509WorkloadApiError:
            raise
        except (ValueError, TypeError, x509.ExtensionNotFound, x509.DuplicateExtension, verification.VerificationError) as exc:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID chain or leaf certificate is malformed or untrusted") from exc
        crls = _parse_crls(getattr(response, "crl", None))
        federated = _validate_ca_bundle_map(getattr(response, "federated_bundles", {})) if getattr(response, "federated_bundles", None) else {}
        if federated and any(domain in federated for domain in (f"spiffe://{self.trust_domain}",)):
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 federated bundle map must not replace the local trust domain")
        self._svid_generation += 1
        self._svid = SpiffeX509SvidMaterial(
            spiffe_id=self.spiffe_id, certificate_chain=chain, private_key=private_key,
            trust_bundle=bundle, crls=crls, hint=str(getattr(entry, "hint", "")),
            generation=self._svid_generation, received_at=self._monotonic(),
        )
        self._last_stream_errors.pop("svid", None)
        self._svid_stream_active = True
        self._svid_disconnected_at = None
        self._svid_ready.set()

    def get_bundle(self, trust_domain: str) -> SpiffeX509BundleSnapshot:
        if self._snapshot is None:
            raise SpiffeX509WorkloadApiError("SPIFFE X.509 trust bundle has not been initialized")
        if not self._bundle_stream_active:
            disconnected = self._bundle_disconnected_at
            if disconnected is None or self._monotonic() - disconnected > self.bundle_max_age_seconds:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509 bundle stream is unavailable; peer verification is fail-closed")
        try:
            expected = parse_spiffe_id(f"spiffe://{trust_domain}").value
        except ValueError as exc:
            raise SpiffeX509WorkloadApiError("requested SPIFFE trust domain is invalid") from exc
        if expected not in self._snapshot.bundles:
            raise SpiffeX509WorkloadApiError("requested SPIFFE trust domain is not in the current bundle snapshot")
        return self._snapshot

    def get_svid(self) -> SpiffeX509SvidMaterial:
        if self._svid is None:
            raise SpiffeX509WorkloadApiError("configured SPIFFE X.509-SVID is not currently authorized")
        if not self._svid_stream_active:
            disconnected = self._svid_disconnected_at
            if disconnected is None or self._monotonic() - disconnected > self.bundle_max_age_seconds:
                raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID stream is unavailable; client authentication is fail-closed")
        now = self._clock()
        if (
            now.tzinfo is None
            or now.astimezone(UTC) < self._svid.certificate_chain[0].not_valid_before_utc
            or now.astimezone(UTC) >= self._svid.certificate_chain[0].not_valid_after_utc
        ):
            raise SpiffeX509WorkloadApiError("SPIFFE X.509-SVID is outside its validity interval or the verification clock is invalid")
        return self._svid

    def get_crls_for_snapshots(
        self,
        bundle: SpiffeX509BundleSnapshot,
        svid: SpiffeX509SvidMaterial,
    ) -> tuple[x509.CertificateRevocationList, ...]:
        """Return CRLs only from one coherent pair of complete RPC snapshots.

        Both RPC streams carry the global CRL set. Their independent receive
        times are not an ordering signal; the complete content must agree.
        The SVID response and bundle response must also identify the same
        trust-bundle roots, preventing a CRL snapshot from being combined with
        a different root generation.
        """
        trust_uri = f"spiffe://{self.trust_domain}"
        bundle_roots = bundle.bundles.get(trust_uri)
        if not bundle_roots:
            raise SpiffeX509WorkloadApiError(
                "SPIFFE bundle snapshot does not contain the configured trust domain"
            )
        bundle_root_fingerprints = tuple(sorted(
            item.fingerprint(hashes.SHA256()) for item in bundle_roots
        ))
        svid_root_fingerprints = tuple(sorted(
            item.fingerprint(hashes.SHA256()) for item in svid.trust_bundle
        ))
        if bundle_root_fingerprints != svid_root_fingerprints:
            raise SpiffeX509WorkloadApiError(
                "SPIFFE X.509-SVID and bundle streams disagree on the current trust-bundle roots"
            )
        bundle_fingerprints = tuple(sorted(
            item.fingerprint(hashes.SHA256()) for item in bundle.crls
        ))
        svid_fingerprints = tuple(sorted(
            item.fingerprint(hashes.SHA256()) for item in svid.crls
        ))
        if bundle_fingerprints != svid_fingerprints:
            raise SpiffeX509WorkloadApiError(
                "SPIFFE X.509-SVID and bundle streams disagree on the current global CRL snapshot"
            )
        return bundle.crls

    def get_crls(self) -> tuple[x509.CertificateRevocationList, ...]:
        """Return CRLs from the current coherent SVID and bundle snapshots."""
        bundle = self.get_bundle(self.trust_domain)
        svid = self.get_svid()
        return self.get_crls_for_snapshots(bundle, svid)

    def check_revocation(
        self,
        certificate: x509.Certificate,
        *,
        issuer_chain: tuple[x509.Certificate, ...] = (),
        trust_domain: str | None = None,
        require_crl: bool = False,
    ) -> bool:
        """Check a certificate chain using one coherent pair of current snapshots."""
        domain = trust_domain or self.trust_domain
        if domain != self.trust_domain:
            raise SpiffeX509WorkloadApiError(
                "revocation trust domain does not match this Workload API client"
            )
        snapshot = self.get_bundle(domain)
        svid = self.get_svid()
        trust_uri = f"spiffe://{domain}"
        roots = tuple(snapshot.bundles[trust_uri])
        crls = self.get_crls_for_snapshots(snapshot, svid)
        try:
            return self._crl_verifier.verify_chain(
                (certificate, *issuer_chain),
                trust_roots=roots,
                crls=crls,
                now=self._clock(),
                require_crl=require_crl,
            )
        except X509CrlValidationError as exc:
            raise SpiffeX509WorkloadApiError(str(exc)) from exc

    async def close(self) -> None:
        self._closed = True
        tasks = (self._bundle_task, self._svid_task)
        self._bundle_task = None
        self._svid_task = None
        for task in tasks:
            if task is not None:
                task.cancel()
        for task in tasks:
            if task is not None:
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        channel = self._channel
        self._channel = None
        self._stub = None
        if channel is not None:
            await channel.close()

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        await self.close()
