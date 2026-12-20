from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

try:  # POSIX only. The package must still import on Windows.
    import fcntl
except ImportError:  # pragma: no cover - exercised on Windows
    fcntl = None  # type: ignore[assignment]

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    padding,
    rsa,
)
from cryptography.x509.oid import CRLEntryExtensionOID, ExtensionOID


class X509CrlFileError(RuntimeError):
    """The configured X.509 CRL distribution file is unsafe or invalid."""


class X509CrlValidationError(RuntimeError):
    """An X.509 CRL cannot be trusted or is inconsistent with prior state."""


class X509CrlStateStore(Protocol):
    """Atomic monotonic state contract shared by file and database backends."""

    def load(self) -> dict[str, tuple[int, str]]: ...

    def update_monotonic(
        self, updates: Mapping[str, tuple[int, str]]
    ) -> dict[str, tuple[int, str]]: ...


class FileX509CrlStateStore:
    """Persist CRL high-water marks in a protected local file.

    Writes are serialized across processes with flock and committed by
    fsync+atomic rename. State and lock files must be regular, owner-owned,
    mode 0600, and live in a non-symlink, non-group/world-writable directory.
    This protects against ordinary process restarts and unprivileged local
    tampering; it is not rollback-proof against a privileged actor who can
    restore old filesystem snapshots. Use an independently monotonic store
    when that threat is in scope.
    """

    schema_version = "adae.x509-crl-state.v1"

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        required_owner_uid: int | None = None,
        maximum_bytes: int = 256 * 1024,
    ) -> None:
        self.path = Path(path).expanduser().absolute()
        if not self.path.name or self.path.name in {".", ".."}:
            raise ValueError("CRL state path must name a file")
        if required_owner_uid is None:
            required_owner_uid = os.geteuid()
        if (
            not isinstance(required_owner_uid, int)
            or isinstance(required_owner_uid, bool)
            or required_owner_uid < 0
        ):
            raise ValueError("required_owner_uid must be a non-negative integer")
        if (
            not isinstance(maximum_bytes, int)
            or isinstance(maximum_bytes, bool)
            or not 1024 <= maximum_bytes <= 4 * 1024 * 1024
        ):
            raise ValueError("maximum_bytes must be between 1 KiB and 4 MiB")
        self.required_owner_uid = required_owner_uid
        self.maximum_bytes = maximum_bytes
        self.lock_path = self.path.with_name(self.path.name + ".lock")

    def _validate_parent(self) -> None:
        try:
            metadata = self.path.parent.lstat()
        except OSError as exc:
            raise X509CrlValidationError(
                "CRL state directory is unavailable"
            ) from exc
        if not stat.S_ISDIR(metadata.st_mode):
            raise X509CrlValidationError(
                "CRL state parent must be a real directory, not a symlink"
            )
        if metadata.st_uid != self.required_owner_uid:
            raise X509CrlValidationError(
                "CRL state directory has an unexpected owner"
            )
        if metadata.st_mode & 0o022:
            raise X509CrlValidationError(
                "CRL state directory must not be group- or world-writable"
            )

    def _validate_private_file(self, descriptor: int, description: str) -> os.stat_result:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise X509CrlValidationError(
                f"CRL {description} must be a regular file"
            )
        if metadata.st_uid != self.required_owner_uid:
            raise X509CrlValidationError(
                f"CRL {description} has an unexpected owner"
            )
        if metadata.st_mode & 0o077:
            raise X509CrlValidationError(
                f"CRL {description} must have owner-only permissions"
            )
        return metadata

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        self._validate_parent()
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.lock_path, flags, 0o600)
        except OSError as exc:
            raise X509CrlValidationError(
                "CRL state lock is unavailable or unsafe"
            ) from exc
        try:
            self._validate_private_file(descriptor, "state lock")
            if fcntl is None:
                raise X509CrlValidationError(
                    "CRL state lock requires POSIX file locking"
                )
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        except X509CrlValidationError:
            raise
        except OSError as exc:
            raise X509CrlValidationError("CRL state lock operation failed") from exc
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)

    def _read_unlocked(self) -> dict[str, tuple[int, str]]:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.path, flags)
        except FileNotFoundError:
            return {}
        except OSError as exc:
            raise X509CrlValidationError(
                "CRL state file is unavailable or unsafe"
            ) from exc
        try:
            metadata = self._validate_private_file(descriptor, "state file")
            if metadata.st_size < 1 or metadata.st_size > self.maximum_bytes:
                raise X509CrlValidationError("CRL state file has an invalid size")
            chunks: list[bytes] = []
            remaining = self.maximum_bytes + 1
            while remaining:
                chunk = os.read(descriptor, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            content = b"".join(chunks)
            if len(content) != metadata.st_size or len(content) > self.maximum_bytes:
                raise X509CrlValidationError("CRL state file changed while being read")
        finally:
            os.close(descriptor)

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            result: dict[str, object] = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate JSON object key")
                result[key] = value
            return result

        try:
            payload = json.loads(content, object_pairs_hook=unique_object)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise X509CrlValidationError("CRL state file is not valid JSON") from exc
        if (
            not isinstance(payload, dict)
            or set(payload) != {"schema_version", "high_water_marks"}
            or payload.get("schema_version") != self.schema_version
            or not isinstance(payload.get("high_water_marks"), dict)
        ):
            raise X509CrlValidationError("CRL state file has an unsupported schema")
        state: dict[str, tuple[int, str]] = {}
        for issuer_key, value in payload["high_water_marks"].items():
            if (
                not isinstance(issuer_key, str)
                or not re.fullmatch(r"[0-9a-f]{64}", issuer_key)
                or not isinstance(value, dict)
                or set(value) != {"crl_number", "crl_sha256"}
            ):
                raise X509CrlValidationError("CRL state file contains an invalid issuer record")
            number = value["crl_number"]
            fingerprint = value["crl_sha256"]
            if (
                not isinstance(number, int)
                or isinstance(number, bool)
                or not 0 <= number < _MAX_CRL_NUMBER
                or not isinstance(fingerprint, str)
                or not re.fullmatch(r"[0-9a-f]{64}", fingerprint)
            ):
                raise X509CrlValidationError("CRL state file contains an invalid high-water mark")
            state[issuer_key] = (number, fingerprint)
        return state

    def _write_unlocked(self, state: Mapping[str, tuple[int, str]]) -> None:
        payload = {
            "schema_version": self.schema_version,
            "high_water_marks": {
                issuer: {"crl_number": value[0], "crl_sha256": value[1]}
                for issuer, value in sorted(state.items())
            },
        }
        encoded = (
            json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        if len(encoded) > self.maximum_bytes:
            raise X509CrlValidationError("CRL state file exceeds its configured size limit")

        temporary = self.path.with_name(
            f".{self.path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = -1
        try:
            descriptor = os.open(temporary, flags, 0o600)
            view = memoryview(encoded)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise OSError("short write while persisting CRL state")
                view = view[written:]
            os.fsync(descriptor)
            os.close(descriptor)
            descriptor = -1
            os.replace(temporary, self.path)
            directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            directory_flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            directory_fd = os.open(self.path.parent, directory_flags)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError as exc:
            raise X509CrlValidationError("failed to atomically persist CRL state") from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def load(self) -> dict[str, tuple[int, str]]:
        with self._exclusive():
            return self._read_unlocked()

    def update_monotonic(
        self, updates: Mapping[str, tuple[int, str]]
    ) -> dict[str, tuple[int, str]]:
        with self._exclusive():
            state = self._read_unlocked()
            changed = False
            for issuer_key, candidate in updates.items():
                if (
                    not isinstance(issuer_key, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", issuer_key)
                    or not isinstance(candidate, tuple)
                    or len(candidate) != 2
                ):
                    raise X509CrlValidationError("invalid CRL state update")
                number, fingerprint = candidate
                if (
                    not isinstance(number, int)
                    or isinstance(number, bool)
                    or not 0 <= number < _MAX_CRL_NUMBER
                    or not isinstance(fingerprint, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", fingerprint)
                ):
                    raise X509CrlValidationError("invalid CRL high-water update")
                previous = state.get(issuer_key)
                if previous is not None:
                    if number < previous[0]:
                        raise X509CrlValidationError(
                            "CRLNumber rollback detected in persistent state"
                        )
                    if number == previous[0] and fingerprint != previous[1]:
                        raise X509CrlValidationError(
                            "CRL equivocation detected in persistent state"
                        )
                if previous is None or number > previous[0]:
                    state[issuer_key] = candidate
                    changed = True
            if changed:
                self._write_unlocked(state)
            return state


_PEM_CRL = re.compile(
    rb"-----BEGIN X509 CRL-----\s+.+?-----END X509 CRL-----",
    re.DOTALL,
)
_MAX_CRL_NUMBER = 1 << 159
_SUPPORTED_CRL_EXTENSIONS = {
    ExtensionOID.CRL_NUMBER,
    ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
}
_SUPPORTED_ENTRY_EXTENSIONS = {
    CRLEntryExtensionOID.CRL_REASON,
    CRLEntryExtensionOID.INVALIDITY_DATE,
}


def _subject_key_identifier(certificate: x509.Certificate) -> bytes:
    try:
        return certificate.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest
    except x509.ExtensionNotFound:
        return x509.SubjectKeyIdentifier.from_public_key(
            certificate.public_key()
        ).digest


def _issuer_identity_digest(issuer: x509.Certificate) -> str:
    """Stable CRL issuer key across certificate reissuance with the same CA key.

    X.509 CRL scope is tied to the issuer distinguished name and key identifier,
    not to one particular CA certificate encoding. A cross-signed or reissued
    certificate for the same subject/key must not reset CRLNumber anti-rollback.
    """
    name_der = issuer.subject.public_bytes()
    key_identifier = _subject_key_identifier(issuer)
    material = (
        b"ADAE-X509-CRL-ISSUER-v1"
        + bytes([0])
        + len(name_der).to_bytes(4, "big")
        + name_der
        + len(key_identifier).to_bytes(4, "big")
        + key_identifier
    )
    return hashlib.sha256(material).hexdigest()


def _issuer_state_keys(issuer: x509.Certificate) -> tuple[str, str]:
    """Return stable issuer identity and legacy certificate-fingerprint keys."""
    return (
        _issuer_identity_digest(issuer),
        issuer.fingerprint(hashes.SHA256()).hex(),
    )


def _authority_matches(
    authority: x509.AuthorityKeyIdentifier | None,
    issuer: x509.Certificate,
) -> bool:
    if authority is None:
        return True
    if (
        authority.key_identifier is not None
        and authority.key_identifier != _subject_key_identifier(issuer)
    ):
        return False
    if (
        authority.authority_cert_serial_number is not None
        and authority.authority_cert_serial_number != issuer.serial_number
    ):
        return False
    if authority.authority_cert_issuer is not None:
        directory_names = [
            name.value
            for name in authority.authority_cert_issuer
            if isinstance(name, x509.DirectoryName)
        ]
        if not directory_names or issuer.issuer not in directory_names:
            return False
    return True


def _verify_signature(
    crl: x509.CertificateRevocationList,
    issuer: x509.Certificate,
) -> None:
    try:
        key = issuer.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            parameters = getattr(crl, "signature_algorithm_parameters", None)
            key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                parameters if isinstance(parameters, padding.PSS) else padding.PKCS1v15(),
                crl.signature_hash_algorithm,
            )
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                ec.ECDSA(crl.signature_hash_algorithm),
            )
        elif isinstance(key, dsa.DSAPublicKey):
            key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                crl.signature_hash_algorithm,
            )
        elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            key.verify(crl.signature, crl.tbs_certlist_bytes)
        else:
            raise X509CrlValidationError("CRL issuer uses an unsupported public-key type")
    except X509CrlValidationError:
        raise
    except Exception as exc:
        raise X509CrlValidationError(
            "CRL signature does not verify against the selected issuer certificate"
        ) from exc


def _validate_crl(
    crl: x509.CertificateRevocationList,
    issuer: x509.Certificate,
    *,
    now: datetime,
    clock_skew: timedelta,
) -> tuple[int, str]:
    if now.tzinfo is None:
        raise X509CrlValidationError("CRL verification clock must be timezone-aware")
    now = now.astimezone(UTC)

    if crl.issuer != issuer.subject:
        raise X509CrlValidationError("CRL issuer name does not match the selected CA")

    try:
        if not issuer.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value.ca:
            raise X509CrlValidationError("CRL signer is not a CA certificate")
        if not issuer.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign:
            raise X509CrlValidationError("CRL signer is not authorized for cRLSign")
    except x509.ExtensionNotFound as exc:
        raise X509CrlValidationError(
            "CRL signer is missing CA constraints or cRLSign key usage"
        ) from exc

    try:
        crl_aki = crl.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value
    except x509.ExtensionNotFound as exc:
        raise X509CrlValidationError(
            "CRL is missing the mandatory AuthorityKeyIdentifier"
        ) from exc
    if crl_aki.key_identifier is None:
        raise X509CrlValidationError(
            "CRL AuthorityKeyIdentifier must contain a key identifier"
        )
    if not _authority_matches(crl_aki, issuer):
        raise X509CrlValidationError("CRL authority key identifier does not match its signer")

    try:
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound as exc:
        raise X509CrlValidationError(
            "CRL is missing the mandatory CRLNumber required for anti-rollback validation"
        ) from exc
    if not isinstance(number, int) or isinstance(number, bool) or not 0 <= number < _MAX_CRL_NUMBER:
        raise X509CrlValidationError("CRLNumber is outside the supported 20-octet range")

    for extension in crl.extensions:
        if extension.oid == ExtensionOID.ISSUING_DISTRIBUTION_POINT:
            raise X509CrlValidationError(
                "scoped, indirect, or partitioned CRLs are not supported"
            )
        if extension.oid == ExtensionOID.DELTA_CRL_INDICATOR:
            raise X509CrlValidationError("delta CRLs are not supported")
        if extension.critical and extension.oid not in _SUPPORTED_CRL_EXTENSIONS:
            raise X509CrlValidationError(
                f"CRL contains an unsupported critical extension: {extension.oid.dotted_string}"
            )

    for revoked in crl:
        for extension in revoked.extensions:
            if extension.oid == CRLEntryExtensionOID.CERTIFICATE_ISSUER:
                raise X509CrlValidationError("indirect CRL entries are not supported")
            if (
                extension.oid == CRLEntryExtensionOID.CRL_REASON
                and extension.value.reason == x509.ReasonFlags.remove_from_crl
            ):
                raise X509CrlValidationError(
                    "removeFromCRL entries are unsupported because delta/unrevocation semantics are not implemented"
                )
            if extension.critical and extension.oid not in _SUPPORTED_ENTRY_EXTENSIONS:
                raise X509CrlValidationError(
                    "CRL entry contains an unsupported critical extension"
                )

    last_update = crl.last_update_utc
    next_update = crl.next_update_utc
    if next_update is None or next_update <= last_update:
        raise X509CrlValidationError("CRL must have a valid nextUpdate after thisUpdate")
    if last_update > now + clock_skew:
        raise X509CrlValidationError("CRL thisUpdate is in the future")
    if now >= next_update:
        raise X509CrlValidationError("CRL has expired")

    _verify_signature(crl, issuer)
    return number, crl.fingerprint(hashes.SHA256()).hex()


class X509CrlVerifier:
    """Strict CRL verifier with monotonic CRL-number anti-rollback checks.

    Supply FileX509CrlStateStore for single-host persistence or a shared
    PostgreSQL state store for multi-host coordination. Without a state store,
    high-water marks remain process-local. Delta,
    indirect and scoped CRLs are rejected rather than interpreted partially.
    """

    def __init__(
        self,
        *,
        clock_skew: timedelta = timedelta(seconds=30),
        state_store: X509CrlStateStore | None = None,
    ) -> None:
        if not isinstance(clock_skew, timedelta) or clock_skew < timedelta(0) or clock_skew > timedelta(minutes=5):
            raise ValueError("clock_skew must be between zero and five minutes")
        self.clock_skew = clock_skew
        self._lock = threading.RLock()
        self._state_store = state_store
        self._high_water = state_store.load() if state_store is not None else {}

    @classmethod
    def from_environment(
        cls,
        *,
        clock_skew: timedelta = timedelta(seconds=30),
        state_path_environment_variable: str = "ADAE_SPIFFE_X509_CRL_STATE_FILE",
    ) -> X509CrlVerifier:
        """Construct a verifier using the configured file or PostgreSQL state backend."""
        path = os.environ.get(state_path_environment_variable)
        database_url = os.environ.get("ADAE_SPIFFE_X509_CRL_STATE_DATABASE_URL")
        if path and database_url:
            raise X509CrlValidationError(
                "configure only one CRL state backend: file or PostgreSQL"
            )
        if database_url:
            # Import lazily so deployments using only the file backend do not
            # initialize PostgreSQL-specific code during module import.
            from .x509_crl_postgres import PostgresX509CrlStateStore

            store: X509CrlStateStore | None = PostgresX509CrlStateStore(
                database_url, require_tls=True
            )
        else:
            store = FileX509CrlStateStore(path) if path else None
        return cls(clock_skew=clock_skew, state_store=store)

    @staticmethod
    def _issuer_for_certificate(
        certificate: x509.Certificate,
        chain_issuers: Iterable[x509.Certificate],
        trust_roots: Iterable[x509.Certificate],
    ) -> x509.Certificate | None:
        candidates = [
            item for item in chain_issuers if item.subject == certificate.issuer
        ]
        if not candidates:
            candidates = [
                item for item in trust_roots if item.subject == certificate.issuer
            ]
        unique = {item.fingerprint(hashes.SHA256()): item for item in candidates}
        candidates = list(unique.values())
        if not candidates:
            return None

        try:
            authority = certificate.extensions.get_extension_for_class(
                x509.AuthorityKeyIdentifier
            ).value
        except x509.ExtensionNotFound:
            authority = None
        candidates = [
            item for item in candidates if _authority_matches(authority, item)
        ]
        if not candidates:
            raise X509CrlValidationError(
                "certificate authority key identifier does not match its trusted issuer"
            )
        if len(candidates) != 1:
            raise X509CrlValidationError(
                "certificate does not identify exactly one trusted CRL issuer"
            )
        return candidates[0]

    def _current_crl(
        self,
        issuer: x509.Certificate,
        crls: tuple[x509.CertificateRevocationList, ...],
        *,
        now: datetime,
        require_crl: bool,
    ) -> tuple[x509.CertificateRevocationList, tuple[int, str]] | None:
        candidates = [item for item in crls if item.issuer == issuer.subject]
        if not candidates:
            if require_crl:
                raise X509CrlValidationError(
                    "no current CRL is available for a certificate issuer whose CRL is required"
                )
            return None

        matching_authority = [
            item for item in candidates
            if _authority_matches(_get_crl_authority_key_identifier(item), issuer)
        ]
        validated = [
            (item, _validate_crl(item, issuer, now=now, clock_skew=self.clock_skew))
            for item in matching_authority
        ]
        if not validated:
            raise X509CrlValidationError(
                "no CRL authority key identifier matches the trusted issuer"
            )

        by_number: dict[int, str] = {}
        for _crl, (number, fingerprint) in validated:
            previous = by_number.get(number)
            if previous is not None and previous != fingerprint:
                raise X509CrlValidationError(
                    "two different CRLs use the same CRLNumber for one issuer"
                )
            by_number[number] = fingerprint

        newest_number = max(by_number)
        newest_fingerprint = by_number[newest_number]
        newest_crls = [
            item for item, (number, fingerprint) in validated
            if number == newest_number and fingerprint == newest_fingerprint
        ]
        return newest_crls[0], (newest_number, newest_fingerprint)

    def verify_chain(
        self,
        chain: tuple[x509.Certificate, ...],
        *,
        trust_roots: tuple[x509.Certificate, ...],
        crls: tuple[x509.CertificateRevocationList, ...],
        now: datetime,
        require_crl: bool = False,
    ) -> bool:
        """Validate applicable CRLs and return True if any chain certificate is revoked."""
        if not isinstance(require_crl, bool):
            raise TypeError("require_crl must be a boolean")
        if not isinstance(chain, tuple) or not chain:
            raise X509CrlValidationError("certificate chain must be a non-empty tuple")
        if not isinstance(trust_roots, tuple) or not isinstance(crls, tuple):
            raise X509CrlValidationError("trust roots and CRLs must be tuples")
        if any(not isinstance(item, x509.Certificate) for item in (*chain, *trust_roots)):
            raise X509CrlValidationError("certificate chain or trust roots contain invalid values")
        if any(not isinstance(item, x509.CertificateRevocationList) for item in crls):
            raise X509CrlValidationError("CRL set contains invalid values")
        if now.tzinfo is None:
            raise X509CrlValidationError("CRL verification clock must be timezone-aware")
        now = now.astimezone(UTC)

        root_fingerprints = {
            item.fingerprint(hashes.SHA256()) for item in trust_roots
        }
        updates: dict[str, tuple[int, str]] = {}
        revoked = False

        for index, certificate in enumerate(chain):
            certificate_fingerprint = certificate.fingerprint(hashes.SHA256())
            if certificate_fingerprint in root_fingerprints:
                continue
            direct_issuers = chain[index + 1:index + 2]
            issuer = self._issuer_for_certificate(
                certificate, direct_issuers, trust_roots
            )
            if issuer is None:
                if require_crl:
                    raise X509CrlValidationError(
                        "no trusted issuer is available for required CRL validation"
                    )
                continue

            selected = self._current_crl(
                issuer, crls, now=now, require_crl=require_crl
            )
            if selected is None:
                continue
            crl, high_water = selected
            issuer_key, legacy_key = _issuer_state_keys(issuer)
            with self._lock:
                previous = updates.get(issuer_key, self._high_water.get(issuer_key))
                legacy_previous = updates.get(
                    legacy_key, self._high_water.get(legacy_key)
                )
            self._check_monotonic(issuer_key, high_water, previous)
            self._check_monotonic(legacy_key, high_water, legacy_previous)
            updates[issuer_key] = high_water
            # Keep the old certificate-fingerprint alias in sync so upgrading
            # from the earlier draft implementation cannot silently reset state.
            updates[legacy_key] = high_water
            if crl.get_revoked_certificate_by_serial_number(
                certificate.serial_number
            ) is not None:
                revoked = True

        # Commit all high-water updates only after the entire chain is validated.
        self._commit_updates(updates)
        return revoked


    def observe_issuers(
        self,
        issuers: tuple[x509.Certificate, ...],
        *,
        crls: tuple[x509.CertificateRevocationList, ...],
        now: datetime,
        require_crl: bool = False,
    ) -> None:
        """Validate and record the newest CRL for each supplied CA certificate."""
        if not isinstance(issuers, tuple) or any(
            not isinstance(item, x509.Certificate) for item in issuers
        ):
            raise X509CrlValidationError("CRL issuer set must be a tuple of certificates")
        updates: dict[str, tuple[int, str]] = {}
        unique = {item.fingerprint(hashes.SHA256()): item for item in issuers}
        for issuer in unique.values():
            selected = self._current_crl(
                issuer, crls, now=now, require_crl=require_crl
            )
            if selected is None:
                continue
            _crl, candidate = selected
            issuer_key, legacy_key = _issuer_state_keys(issuer)
            with self._lock:
                previous = updates.get(issuer_key, self._high_water.get(issuer_key))
                legacy_previous = updates.get(
                    legacy_key, self._high_water.get(legacy_key)
                )
            self._check_monotonic(issuer_key, candidate, previous)
            self._check_monotonic(legacy_key, candidate, legacy_previous)
            updates[issuer_key] = candidate
            updates[legacy_key] = candidate
        self._commit_updates(updates)

    @staticmethod
    def _check_monotonic(
        issuer_key: str, candidate: tuple[int, str], previous: tuple[int, str] | None
    ) -> None:
        if previous is None:
            return
        number, fingerprint = candidate
        previous_number, previous_fingerprint = previous
        if number < previous_number:
            raise X509CrlValidationError(
                "CRLNumber rollback detected for a previously verified issuer"
            )
        if number == previous_number and fingerprint != previous_fingerprint:
            raise X509CrlValidationError(
                "CRL equivocation detected: CRL content changed without a new CRLNumber"
            )

    def _commit_updates(self, updates: dict[str, tuple[int, str]]) -> None:
        with self._lock:
            if self._state_store is not None:
                # Each backend compares and commits its shared state atomically;
                # a stale verifier instance cannot overwrite a newer high-water.
                self._high_water = self._state_store.update_monotonic(updates)
                return
            for issuer_key, candidate in updates.items():
                previous = self._high_water.get(issuer_key)
                self._check_monotonic(issuer_key, candidate, previous)
                if previous is None or candidate[0] > previous[0]:
                    self._high_water[issuer_key] = candidate

    def high_water_mark(self, issuer: x509.Certificate) -> tuple[int, str] | None:
        """Return the accepted CRL number and content fingerprint for an issuer."""
        stable_key, legacy_key = _issuer_state_keys(issuer)
        with self._lock:
            if self._state_store is not None:
                self._high_water = self._state_store.load()
            stable = self._high_water.get(stable_key)
            legacy = self._high_water.get(legacy_key)
            if stable is not None and legacy is not None:
                self._check_monotonic(stable_key, stable, legacy)
                return stable
            return stable or legacy


def _get_crl_authority_key_identifier(
    crl: x509.CertificateRevocationList,
) -> x509.AuthorityKeyIdentifier | None:
    try:
        return crl.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value
    except x509.ExtensionNotFound:
        return None


class PemFileX509CrlProvider:
    """Read a bounded, non-symlink PEM CRL bundle from a protected local path.

    This class supplies distribution, not trust. The consumer must still
    validate CRL issuer binding, signature, freshness, scope and CRLNumber.
    Files may be root-owned and world-readable, but must not be group/world
    writable. O_NOFOLLOW and fstat prevent symlink and path-replacement tricks.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        maximum_bytes: int = 4 * 1024 * 1024,
        maximum_crls: int = 128,
        required_owner_uid: int | None = None,
    ) -> None:
        if not isinstance(maximum_bytes, int) or isinstance(maximum_bytes, bool) or not 1 <= maximum_bytes <= 64 * 1024 * 1024:
            raise ValueError("maximum_bytes must be between 1 byte and 64 MiB")
        if not isinstance(maximum_crls, int) or isinstance(maximum_crls, bool) or not 1 <= maximum_crls <= 1024:
            raise ValueError("maximum_crls must be between 1 and 1024")
        if required_owner_uid is not None and (
            not isinstance(required_owner_uid, int) or isinstance(required_owner_uid, bool) or required_owner_uid < 0
        ):
            raise ValueError("required_owner_uid must be a non-negative integer or None")
        self.path = Path(path)
        self.maximum_bytes = maximum_bytes
        self.maximum_crls = maximum_crls
        self.required_owner_uid = required_owner_uid

    def __call__(self) -> tuple[x509.CertificateRevocationList, ...]:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.path, flags)
        except OSError as exc:
            raise X509CrlFileError(
                "configured CRL distribution file is unavailable or is a symlink"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise X509CrlFileError("configured CRL distribution path must be a regular file")
            if metadata.st_mode & 0o022:
                raise X509CrlFileError(
                    "configured CRL distribution file must not be group- or world-writable"
                )
            if self.required_owner_uid is not None and metadata.st_uid != self.required_owner_uid:
                raise X509CrlFileError("configured CRL distribution file has an unexpected owner")
            if metadata.st_size < 1 or metadata.st_size > self.maximum_bytes:
                raise X509CrlFileError("configured CRL distribution file has an invalid size")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                content = stream.read(self.maximum_bytes + 1)
            if len(content) > self.maximum_bytes:
                raise X509CrlFileError("configured CRL distribution file exceeds its size limit")
        finally:
            os.close(descriptor)

        blocks = _PEM_CRL.findall(content)
        if not blocks or len(blocks) > self.maximum_crls:
            raise X509CrlFileError(
                "configured CRL distribution file has no CRLs or exceeds the CRL count limit"
            )
        if _PEM_CRL.sub(b"", content).strip():
            raise X509CrlFileError(
                "configured CRL distribution file contains non-CRL content"
            )

        unique: dict[str, x509.CertificateRevocationList] = {}
        for block in blocks:
            try:
                crl = x509.load_pem_x509_crl(block)
            except ValueError as exc:
                raise X509CrlFileError(
                    "configured CRL distribution file contains invalid PEM"
                ) from exc
            unique[crl.fingerprint(hashes.SHA256()).hex()] = crl
        return tuple(unique.values())
