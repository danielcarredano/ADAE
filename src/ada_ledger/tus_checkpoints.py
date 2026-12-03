"""Durable, encrypted PostgreSQL checkpoints for Supabase TUS uploads."""
from __future__ import annotations

import base64
import os
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class TusCheckpointError(RuntimeError):
    """Base error for durable TUS upload state."""


class TusCheckpointBusy(TusCheckpointError):
    """Another worker currently owns the unexpired upload lease."""


class TusCheckpointLost(TusCheckpointError):
    """The worker lost its lease/fence and must stop sending chunks."""


class TusCheckpointConflict(TusCheckpointError):
    """A content-addressed key is already registered for different content."""


class TusCheckpointIntegrityError(TusCheckpointError):
    """Encrypted checkpoint state cannot be authenticated."""


@dataclass(frozen=True, slots=True)
class TusUploadLease:
    checkpoint_id: uuid.UUID
    tenant_id: str
    bucket_id: str
    object_key: str
    payload_sha256: str
    payload_bytes: int
    owner_id: uuid.UUID
    fence: int
    offset: int
    state: str
    has_session: bool
    session_expires_at: datetime | None


class PostgresTusCheckpointStore:
    """PostgreSQL-backed upload registry with encrypted session URLs and fencing.

    Only metadata and the encrypted TUS capability URL are stored. The encryption
    key is an independent 32-byte secret supplied by the server environment.
    Every state mutation checks both the lease owner and its monotonic fence.
    """

    def __init__(
        self,
        conninfo: str,
        encryption_key: bytes,
        *,
        lease_seconds: int = 300,
        require_tls: bool = True,
        pool_factory: Any | None = None,
    ) -> None:
        if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
            raise ValueError("TUS checkpoint encryption key must be exactly 32 bytes")
        if not isinstance(lease_seconds, int) or not 30 <= lease_seconds <= 3600:
            raise ValueError("TUS checkpoint lease_seconds must be between 30 and 3600")
        if not conninfo or not conninfo.strip():
            raise ValueError("PostgreSQL connection string is required")
        if require_tls:
            parsed = urlsplit(conninfo) if conninfo.startswith(("postgres://", "postgresql://")) else None
            sslmode = (
                (parse_qs(parsed.query).get("sslmode") or [None])[0]
                if parsed
                else re.search(r"(?i)(?:^|\s)sslmode\s*=\s*([^\s]+)", conninfo)
            )
            if hasattr(sslmode, "group"):
                sslmode = sslmode.group(1)
            if sslmode not in {"require", "verify-ca", "verify-full"}:
                raise ValueError("TUS checkpoint PostgreSQL connection must explicitly require TLS")

        if pool_factory is None:
            try:
                from psycopg_pool import ConnectionPool
            except ImportError as exc:  # pragma: no cover - dependency is pinned by project
                raise RuntimeError("install the project's psycopg[binary,pool] dependency") from exc
            pool_factory = ConnectionPool

        self._key = encryption_key
        self.lease_seconds = lease_seconds
        self._pool = pool_factory(
            conninfo,
            min_size=1,
            max_size=5,
            kwargs={"prepare_threshold": None},
            open=True,
        )
        if require_tls:
            try:
                with self._pool.connection() as conn:
                    if not bool(conn.info.ssl_in_use):
                        raise ValueError("TUS checkpoint database connection did not negotiate TLS")
            except Exception:
                self.close()
                raise

    @classmethod
    def from_env(cls) -> PostgresTusCheckpointStore:
        """Create the durable checkpoint store from server-only environment values."""
        conninfo = (
            os.environ.get("ADAE_TUS_CHECKPOINT_DATABASE_URL")
            or os.environ.get("ADAE_DATABASE_URL")
        )
        key_value = os.environ.get("ADAE_TUS_CHECKPOINT_KEY")
        if not conninfo or not key_value:
            raise ValueError(
                "large Supabase uploads require ADAE_TUS_CHECKPOINT_DATABASE_URL "
                "(or ADAE_DATABASE_URL) and ADAE_TUS_CHECKPOINT_KEY"
            )
        try:
            key = base64.b64decode(key_value, validate=True)
        except (ValueError, base64.binascii.Error) as exc:
            raise ValueError("ADAE_TUS_CHECKPOINT_KEY must be standard base64-encoded 32-byte key material") from exc
        return cls(conninfo, key)

    def close(self) -> None:
        self._pool.close()

    @staticmethod
    def _aad(
        tenant_id: str,
        bucket_id: str,
        object_key: str,
        payload_sha256: str,
        payload_bytes: int,
    ) -> bytes:
        return "\x00".join(
            (
                "adae-tus-checkpoint-v1",
                tenant_id,
                bucket_id,
                object_key,
                payload_sha256,
                str(payload_bytes),
            )
        ).encode("utf-8")

    def _encrypt_url(self, lease: TusUploadLease, upload_url: str) -> tuple[bytes, bytes]:
        from secrets import token_bytes

        nonce = token_bytes(12)
        ciphertext = AESGCM(self._key).encrypt(
            nonce,
            upload_url.encode("utf-8"),
            self._aad(
                lease.tenant_id,
                lease.bucket_id,
                lease.object_key,
                lease.payload_sha256,
                lease.payload_bytes,
            ),
        )
        return ciphertext, nonce

    def _decrypt_url(self, lease: TusUploadLease, ciphertext: bytes, nonce: bytes) -> str:
        try:
            value = AESGCM(self._key).decrypt(
                nonce,
                ciphertext,
                self._aad(
                    lease.tenant_id,
                    lease.bucket_id,
                    lease.object_key,
                    lease.payload_sha256,
                    lease.payload_bytes,
                ),
            ).decode("utf-8")
        except (InvalidTag, UnicodeDecodeError) as exc:
            raise TusCheckpointIntegrityError("stored TUS session URL failed AES-GCM authentication") from exc
        parts = urlsplit(value)
        if parts.scheme != "https" or not parts.netloc or parts.username or parts.password:
            raise TusCheckpointIntegrityError("stored TUS session URL is not an absolute HTTPS URL")
        return value

    def acquire(
        self,
        *,
        tenant_id: str,
        bucket_id: str,
        object_key: str,
        payload_sha256: str,
        payload_bytes: int,
        owner_id: uuid.UUID,
    ) -> TusUploadLease:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", tenant_id):
            raise ValueError("invalid checkpoint tenant identifier")
        if not re.fullmatch(r"[0-9a-f]{64}", payload_sha256):
            raise ValueError("invalid checkpoint payload SHA-256")
        if payload_bytes < 1 or not isinstance(owner_id, uuid.UUID):
            raise ValueError("invalid checkpoint byte length or lease owner")
        if not bucket_id or not object_key:
            raise ValueError("checkpoint bucket and object key are required")

        with self._pool.connection() as conn, conn.transaction():
            conn.execute(
                """
                INSERT INTO public.ada_tus_upload_checkpoints
                    (tenant_id, bucket_id, object_key, payload_sha256, payload_bytes)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (bucket_id, object_key) DO NOTHING
                """,
                (tenant_id, bucket_id, object_key, payload_sha256, payload_bytes),
            )
            cursor = conn.execute(
                """
                SELECT id, tenant_id, bucket_id, object_key, payload_sha256,
                       payload_bytes, tus_offset, state, upload_url_ciphertext,
                       upload_url_nonce, session_expires_at, lease_owner, lease_expires_at, fence
                FROM public.ada_tus_upload_checkpoints
                WHERE bucket_id = %s AND object_key = %s
                FOR UPDATE
                """,
                (bucket_id, object_key),
            )
            row = cursor.fetchone()
            if row is None:
                raise TusCheckpointError("checkpoint row disappeared during lease acquisition")
            (
                checkpoint_id,
                stored_tenant,
                stored_bucket,
                stored_key,
                stored_digest,
                stored_bytes,
                offset,
                state,
                ciphertext,
                nonce,
                session_expires_at,
                current_owner,
                lease_expires_at,
                fence,
            ) = row

            if (
                stored_tenant != tenant_id
                or stored_bucket != bucket_id
                or stored_key != object_key
                or stored_digest.strip() != payload_sha256
                or int(stored_bytes) != payload_bytes
            ):
                raise TusCheckpointConflict("object key is already checkpointed for different tenant/content")

            if state == "complete":
                return TusUploadLease(
                    checkpoint_id, tenant_id, bucket_id, object_key, payload_sha256,
                    payload_bytes, owner_id, int(fence), int(offset), state, False, session_expires_at,
                )

            now = datetime.now(UTC)
            if (
                current_owner is not None
                and lease_expires_at is not None
                and lease_expires_at > now
                and current_owner != owner_id
            ):
                raise TusCheckpointBusy("another worker holds the active TUS upload lease")

            session_expired = session_expires_at is not None and session_expires_at <= now
            if session_expired or state in {"expired", "failed"}:
                state = "preparing"
                offset = 0
                ciphertext = None
                nonce = None
                session_expires_at = None

            new_fence = int(fence) + 1
            cursor = conn.execute(
                """
                UPDATE public.ada_tus_upload_checkpoints
                SET lease_owner = %s,
                    lease_expires_at = now() + (%s * interval '1 second'),
                    fence = %s,
                    state = %s,
                    tus_offset = %s,
                    upload_url_ciphertext = %s,
                    upload_url_nonce = %s,
                    session_expires_at = %s,
                    last_error_code = NULL,
                    updated_at = now()
                WHERE id = %s
                RETURNING lease_expires_at
                """,
                (
                    owner_id,
                    self.lease_seconds,
                    new_fence,
                    state,
                    int(offset),
                    ciphertext,
                    nonce,
                    session_expires_at,
                    checkpoint_id,
                ),
            )
            lease_expires_at = cursor.fetchone()[0]

        return TusUploadLease(
            checkpoint_id,
            tenant_id,
            bucket_id,
            object_key,
            payload_sha256,
            payload_bytes,
            owner_id,
            new_fence,
            int(offset),
            state,
            ciphertext is not None,
            session_expires_at,
        )

    def _require_fenced_update(self, cursor: Any, action: str) -> None:
        if cursor.rowcount != 1:
            raise TusCheckpointLost(f"TUS upload lease expired or was superseded before {action}")

    def renew(self, lease: TusUploadLease) -> None:
        with self._pool.connection() as conn:
            cursor = conn.execute(
                """
                UPDATE public.ada_tus_upload_checkpoints
                SET lease_expires_at = now() + (%s * interval '1 second'), updated_at = now()
                WHERE id = %s AND lease_owner = %s AND fence = %s
                  AND lease_expires_at > now() AND state = 'uploading'
                """,
                (self.lease_seconds, lease.checkpoint_id, lease.owner_id, lease.fence),
            )
            self._require_fenced_update(cursor, "lease renewal")

    def save_session(self, lease: TusUploadLease, upload_url: str, expires_at: datetime) -> None:
        ciphertext, nonce = self._encrypt_url(lease, upload_url)
        with self._pool.connection() as conn:
            cursor = conn.execute(
                """
                UPDATE public.ada_tus_upload_checkpoints
                SET upload_url_ciphertext = %s, upload_url_nonce = %s,
                    state = 'uploading', tus_offset = 0, session_expires_at = %s,
                    lease_expires_at = now() + (%s * interval '1 second'),
                    updated_at = now()
                WHERE id = %s AND lease_owner = %s AND fence = %s
                  AND lease_expires_at > now() AND state = 'preparing'
                """,
                (
                    ciphertext, nonce, expires_at, self.lease_seconds,
                    lease.checkpoint_id, lease.owner_id, lease.fence,
                ),
            )
            self._require_fenced_update(cursor, "session persistence")

    def get_upload_url(self, lease: TusUploadLease) -> str | None:
        with self._pool.connection() as conn:
            cursor = conn.execute(
                """
                SELECT upload_url_ciphertext, upload_url_nonce
                FROM public.ada_tus_upload_checkpoints
                WHERE id = %s AND lease_owner = %s AND fence = %s
                  AND lease_expires_at > now() AND state IN ('preparing', 'uploading')
                """,
                (lease.checkpoint_id, lease.owner_id, lease.fence),
            )
            row = cursor.fetchone()
        if row is None:
            raise TusCheckpointLost("TUS upload lease expired or was superseded before session read")
        ciphertext, nonce = row
        if ciphertext is None:
            return None
        if nonce is None:
            raise TusCheckpointIntegrityError("encrypted TUS URL is missing its nonce")
        return self._decrypt_url(lease, bytes(ciphertext), bytes(nonce))

    def record_offset(self, lease: TusUploadLease, offset: int) -> None:
        if not isinstance(offset, int) or isinstance(offset, bool) or not 0 <= offset <= lease.payload_bytes:
            raise ValueError("TUS remote offset is outside the object length")
        with self._pool.connection() as conn:
            cursor = conn.execute(
                """
                UPDATE public.ada_tus_upload_checkpoints
                SET tus_offset = %s,
                    lease_expires_at = now() + (%s * interval '1 second'),
                    updated_at = now()
                WHERE id = %s AND lease_owner = %s AND fence = %s
                  AND lease_expires_at > now() AND state = 'uploading'
                  AND tus_offset <= %s
                """,
                (
                    offset, self.lease_seconds, lease.checkpoint_id,
                    lease.owner_id, lease.fence, offset,
                ),
            )
            self._require_fenced_update(cursor, "offset checkpoint")

    def reset_expired_session(self, lease: TusUploadLease) -> None:
        with self._pool.connection() as conn:
            cursor = conn.execute(
                """
                UPDATE public.ada_tus_upload_checkpoints
                SET state = 'preparing', upload_url_ciphertext = NULL,
                    upload_url_nonce = NULL, session_expires_at = NULL,
                    tus_offset = 0,
                    lease_expires_at = now() + (%s * interval '1 second'),
                    updated_at = now()
                WHERE id = %s AND lease_owner = %s AND fence = %s
                  AND lease_expires_at > now() AND state = 'uploading'
                """,
                (self.lease_seconds, lease.checkpoint_id, lease.owner_id, lease.fence),
            )
            self._require_fenced_update(cursor, "session reset")

    def mark_complete(self, lease: TusUploadLease) -> None:
        with self._pool.connection() as conn:
            cursor = conn.execute(
                """
                UPDATE public.ada_tus_upload_checkpoints
                SET state = 'complete', tus_offset = payload_bytes,
                    upload_url_ciphertext = NULL, upload_url_nonce = NULL,
                    lease_owner = NULL, lease_expires_at = NULL,
                    completed_at = now(), updated_at = now(), last_error_code = NULL
                WHERE id = %s AND lease_owner = %s AND fence = %s
                  AND lease_expires_at > now() AND state IN ('preparing', 'uploading')
                """,
                (lease.checkpoint_id, lease.owner_id, lease.fence),
            )
            self._require_fenced_update(cursor, "completion commit")

    def release(self, lease: TusUploadLease, error: Exception | None = None) -> None:
        error_code = None
        if error is not None:
            error_code = re.sub(r"[^A-Za-z0-9_]", "", type(error).__name__)[:64] or "UploadError"
        with self._pool.connection() as conn:
            cursor = conn.execute(
                """
                UPDATE public.ada_tus_upload_checkpoints
                SET lease_owner = NULL, lease_expires_at = NULL,
                    last_error_code = %s, updated_at = now()
                WHERE id = %s AND lease_owner = %s AND fence = %s
                """,
                (error_code, lease.checkpoint_id, lease.owner_id, lease.fence),
            )
            if cursor.rowcount not in {0, 1}:
                raise TusCheckpointError("unexpected row count when releasing TUS upload lease")
