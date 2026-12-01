from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes


class X509CrlFileError(RuntimeError):
    """The configured X.509 CRL distribution file is unsafe or invalid."""


_PEM_CRL = re.compile(
    rb"-----BEGIN X509 CRL-----\s+.+?-----END X509 CRL-----",
    re.DOTALL,
)


class PemFileX509CrlProvider:
    """Read a bounded, non-symlink PEM CRL bundle from a protected local path.

    This class supplies distribution, not trust: the consuming TLS stack still
    validates each CRL signature, issuer relationship, and validity interval.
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
        if not isinstance(maximum_bytes, int) or not 1 <= maximum_bytes <= 64 * 1024 * 1024:
            raise ValueError("maximum_bytes must be between 1 byte and 64 MiB")
        if not isinstance(maximum_crls, int) or not 1 <= maximum_crls <= 1024:
            raise ValueError("maximum_crls must be between 1 and 1024")
        if required_owner_uid is not None and (not isinstance(required_owner_uid, int) or required_owner_uid < 0):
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
            raise X509CrlFileError("configured CRL distribution file is unavailable or is a symlink") from exc
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise X509CrlFileError("configured CRL distribution path must be a regular file")
            if metadata.st_mode & 0o022:
                raise X509CrlFileError("configured CRL distribution file must not be group- or world-writable")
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
            raise X509CrlFileError("configured CRL distribution file has no CRLs or exceeds the CRL count limit")
        if _PEM_CRL.sub(b"", content).strip():
            raise X509CrlFileError("configured CRL distribution file contains non-CRL content")

        unique: dict[str, x509.CertificateRevocationList] = {}
        for block in blocks:
            try:
                crl = x509.load_pem_x509_crl(block)
            except ValueError as exc:
                raise X509CrlFileError("configured CRL distribution file contains invalid PEM") from exc
            unique[crl.fingerprint(hashes.SHA256()).hex()] = crl
        return tuple(unique.values())
