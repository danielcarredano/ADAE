from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.request import HTTPRedirectHandler

from .tus_checkpoints import (
    PostgresTusCheckpointStore,
    TusCheckpointBusy,
    TusCheckpointConflict,
    TusCheckpointIntegrityError,
    TusCheckpointLost,
)


class _NoTusRedirect(HTTPRedirectHandler):
    """Never forward Storage bearer credentials to a redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ObjectStoreError(RuntimeError):
    """Base error for remote object storage operations."""


class ObjectNotFoundError(ObjectStoreError):
    """The requested object does not exist."""


class ObjectConflictError(ObjectStoreError):
    """An immutable object key already contains different bytes."""


class ObjectIntegrityError(ObjectStoreError):
    """Downloaded bytes do not match the expected content digest."""


class ObjectStoreAuthorizationError(ObjectStoreError):
    """The storage provider rejected the operation."""


class ObjectStoreBusyError(ObjectStoreError):
    """A different worker currently owns this immutable object's upload lease."""


@dataclass(frozen=True, slots=True)
class StoredObject:
    key: str
    sha256: str
    size_bytes: int
    created: bool
    etag: str | None = None


class SupabaseObjectStore:
    """Private Supabase Storage adapter with create-only, content-addressed writes.

    Pass already-encrypted backup artifacts to this class. The storage token must
    remain server-side; never instantiate this adapter in browser/client code with
    a service-role key. This adapter intentionally exposes no overwrite or delete
    method. Supabase Storage does not provide S3 object versioning/object lock.
    """

    def __init__(
        self,
        project_url: str,
        api_key: str,
        storage_token: str | None = None,
        *,
        bucket: str = "adae-backup-archive",
        timeout: float = 30.0,
        opener: Callable[..., object] | None = None,
        checkpoint_store: PostgresTusCheckpointStore | None = None,
    ) -> None:
        if not project_url.startswith("https://"):
            raise ValueError("Supabase project URL must use HTTPS")
        if not api_key:
            raise ValueError("Supabase API key is required")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}[a-z0-9]", bucket):
            raise ValueError("invalid Supabase Storage bucket name")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self._base_url = project_url.rstrip("/")
        self._api_key = api_key
        self._storage_token = storage_token
        self.bucket = bucket
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen
        self._tus_opener = opener or urllib.request.build_opener(_NoTusRedirect()).open
        self._checkpoint_store = checkpoint_store

    @classmethod
    def from_env(cls) -> SupabaseObjectStore:
        """Build the server-side adapter from environment configuration."""
        required = {
            "ADAE_SUPABASE_URL": os.environ.get("ADAE_SUPABASE_URL"),
            "ADAE_SUPABASE_API_KEY": os.environ.get("ADAE_SUPABASE_API_KEY"),
        }
        missing = [name for name, value in required.items() if not value]
        if missing:
            raise ValueError(f"missing required environment variables: {', '.join(missing)}")
        checkpoint_store = None
        if os.environ.get("ADAE_TUS_CHECKPOINT_DATABASE_URL") or os.environ.get("ADAE_TUS_CHECKPOINT_KEY"):
            checkpoint_store = PostgresTusCheckpointStore.from_env()
        return cls(
            required["ADAE_SUPABASE_URL"] or "",
            required["ADAE_SUPABASE_API_KEY"] or "",
            os.environ.get("ADAE_SUPABASE_STORAGE_TOKEN"),
            bucket=os.environ.get("ADAE_SUPABASE_BUCKET", "adae-backup-archive"),
            checkpoint_store=checkpoint_store,
        )

    def close(self) -> None:
        """Close the durable checkpoint database pool, when configured."""
        if self._checkpoint_store is not None:
            self._checkpoint_store.close()

    @staticmethod
    def content_key(tenant_id: str, artifact_id: str, payload: bytes, *, suffix: str = "enc") -> str:
        """Return a deterministic key bound to tenant, artifact and payload hash."""
        safe = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
        if not safe.fullmatch(tenant_id) or tenant_id in {".", ".."}:
            raise ValueError("invalid tenant identifier")
        if not safe.fullmatch(artifact_id) or artifact_id in {".", ".."}:
            raise ValueError("invalid artifact identifier")
        if not re.fullmatch(r"[a-z0-9]{1,8}", suffix):
            raise ValueError("invalid object key suffix")
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("backup artifact must be non-empty bytes")
        digest = hashlib.sha256(payload).hexdigest()
        return f"v1/{tenant_id}/{digest[:2]}/{digest}/{artifact_id}.{suffix}"

    @staticmethod
    def _validate_key(key: str) -> str:
        if not isinstance(key, str) or not key or key.startswith("/") or "\\" in key:
            raise ValueError("object key must be a relative slash-separated path")
        parts = key.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            raise ValueError("object key contains an unsafe path segment")
        if any(ord(char) < 32 or ord(char) == 127 for char in key):
            raise ValueError("object key contains a control character")
        return "/".join(urllib.parse.quote(part, safe="-._~") for part in parts)

    def _request(
        self,
        method: str,
        key: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        encoded_key = self._validate_key(key)
        url = f"{self._base_url}/storage/v1/object/{self.bucket}/{encoded_key}"
        request_headers = {
            "apikey": self._api_key,
            "Accept": "application/json",
        }
        if self._storage_token:
            request_headers["Authorization"] = f"Bearer {self._storage_token}"
        if headers:
            request_headers.update(headers)
        request = urllib.request.Request(url, data=body, headers=request_headers, method=method)
        try:
            response = self._opener(request, timeout=self.timeout)
            with response:  # type: ignore[attr-defined]
                return response.status, response.read(), dict(response.headers.items())
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), dict(exc.headers.items())
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ObjectStoreError(f"Supabase Storage {method} request failed: {type(exc).__name__}") from exc

    @staticmethod
    def _error_detail(body: bytes) -> str:
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                return str(parsed.get("message") or parsed.get("error") or parsed.get("statusCode") or "provider error")[:200]
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass
        return "provider error"

    def _tus_base_url(self) -> str:
        parsed = urllib.parse.urlsplit(self._base_url)
        host = parsed.hostname or ""
        if host.endswith(".supabase.co") and not host.endswith(".storage.supabase.co"):
            host = host.removesuffix(".supabase.co") + ".storage.supabase.co"
        netloc = host if parsed.port is None else f"{host}:{parsed.port}"
        return urllib.parse.urlunsplit((parsed.scheme, netloc, "", "", ""))

    def _tus_request(self, url: str, method: str, *, body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, bytes, dict[str, str]]:
        requested = urllib.parse.urlsplit(url)
        trusted = urllib.parse.urlsplit(self._tus_base_url())
        if requested.scheme != "https" or requested.netloc != trusted.netloc:
            raise ObjectStoreError("Supabase TUS request URL is outside the trusted HTTPS storage origin")
        request_headers = {
            "apikey": self._api_key,
            "Tus-Resumable": "1.0.0",
            "Accept": "application/json",
        }
        if self._storage_token:
            request_headers["Authorization"] = f"Bearer {self._storage_token}"
        if headers:
            request_headers.update(headers)
        request = urllib.request.Request(url, data=body, headers=request_headers, method=method)
        try:
            response = self._tus_opener(request, timeout=self.timeout)
            with response:  # type: ignore[attr-defined]
                return response.status, response.read(), dict(response.headers.items())
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), dict(exc.headers.items())
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ObjectStoreError(f"Supabase Storage resumable {method} request failed: {type(exc).__name__}") from exc

    def _create_tus_session(self, key: str, payload: bytes) -> str:
        encoded_key = self._validate_key(key)
        base = self._tus_base_url()
        metadata = {
            "bucketName": self.bucket,
            "objectName": urllib.parse.unquote(encoded_key),
            "contentType": "application/octet-stream",
            "cacheControl": "0",
        }
        encoded_metadata = ",".join(
            f"{name} {base64.b64encode(value.encode()).decode('ascii')}" for name, value in metadata.items()
        )
        endpoint = f"{base}/storage/v1/upload/resumable"
        status, body, headers = self._tus_request(
            endpoint,
            "POST",
            body=b"",
            headers={
                "Upload-Length": str(len(payload)),
                "Upload-Metadata": encoded_metadata,
                "x-upsert": "false",
                "Content-Length": "0",
            },
        )
        if status in {400, 409}:
            detail = self._error_detail(body)
            if "already exists" in detail.lower() or "duplicate" in detail.lower():
                raise ObjectConflictError("immutable object key already exists; verify it before creating a TUS session")
        if status in {401, 403}:
            raise ObjectStoreAuthorizationError(f"Supabase Storage resumable session rejected ({status})")
        if status not in {201, 200}:
            raise ObjectStoreError(
                f"Supabase Storage resumable upload creation failed ({status}): {self._error_detail(body)}"
            )
        location = headers.get("Location") or headers.get("location")
        if not location:
            raise ObjectStoreError("Supabase Storage resumable upload omitted its upload location")
        upload_url = urllib.parse.urljoin(endpoint, location)
        upload_parts = urllib.parse.urlsplit(upload_url)
        base_parts = urllib.parse.urlsplit(base)
        if (
            upload_parts.scheme != "https"
            or upload_parts.netloc != base_parts.netloc
            or not upload_parts.path.startswith("/storage/v1/upload/resumable/")
        ):
            raise ObjectStoreError("Supabase Storage returned an unsafe resumable upload location")
        return upload_url

    def _head_tus_offset(self, upload_url: str, expected_bytes: int) -> int | None:
        status, body, headers = self._tus_request(upload_url, "HEAD")
        if status in {404, 410}:
            return None
        if status in {401, 403}:
            raise ObjectStoreAuthorizationError(f"Supabase Storage resumable session rejected ({status})")
        if status != 200:
            raise ObjectStoreError(f"Supabase Storage resumable HEAD failed ({status}): {self._error_detail(body)}")
        try:
            offset = int(headers.get("Upload-Offset") or headers.get("upload-offset") or "-1")
            length = int(headers.get("Upload-Length") or headers.get("upload-length") or "-1")
        except ValueError as exc:
            raise ObjectStoreError("Supabase TUS HEAD returned an invalid offset or length") from exc
        if offset < 0 or length < 1:
            raise ObjectStoreError("Supabase TUS HEAD omitted a valid offset or upload length")
        if length != expected_bytes or offset > expected_bytes:
            raise ObjectIntegrityError("Supabase TUS session length/offset does not match the requested artifact")
        return offset

    def _verify_completed_object(self, key: str, digest: str, payload_bytes: int) -> bool:
        try:
            existing = self.get(key, expected_sha256=digest)
        except ObjectNotFoundError:
            return False
        if len(existing) != payload_bytes:
            raise ObjectIntegrityError("completed TUS object size differs from the checkpoint")
        return True

    def _put_resumable(self, key: str, payload: bytes, digest: str) -> StoredObject:
        """Upload through TUS while persisting encrypted session state and confirmed offsets."""
        if not self._storage_token:
            raise ObjectStoreAuthorizationError(
                "resumable uploads require ADAE_SUPABASE_STORAGE_TOKEN with a Supabase JWT"
            )
        if self._checkpoint_store is None:
            raise ObjectStoreError(
                "large Supabase uploads require a durable PostgreSQL TUS checkpoint store; "
                "configure ADAE_TUS_CHECKPOINT_DATABASE_URL and ADAE_TUS_CHECKPOINT_KEY"
            )

        tenant_id = key.split("/", 2)[1] if key.startswith("v1/") and len(key.split("/", 2)) == 3 else ""
        if not tenant_id:
            raise ValueError("durable TUS upload keys must use the content-addressed v1/<tenant>/... layout")
        owner_id = uuid.uuid4()
        try:
            lease = self._checkpoint_store.acquire(
                tenant_id=tenant_id,
                bucket_id=self.bucket,
                object_key=key,
                payload_sha256=digest,
                payload_bytes=len(payload),
                owner_id=owner_id,
            )
        except TusCheckpointBusy as exc:
            raise ObjectStoreBusyError("another worker is already uploading this object") from exc
        except TusCheckpointConflict as exc:
            raise ObjectConflictError("object key is already checkpointed for different content") from exc

        if lease.state == "complete":
            if not self._verify_completed_object(key, digest, len(payload)):
                raise ObjectIntegrityError("checkpoint says complete but the remote object is missing")
            return StoredObject(key, digest, len(payload), False)

        try:
            if self._verify_completed_object(key, digest, len(payload)):
                self._checkpoint_store.mark_complete(lease)
                return StoredObject(key, digest, len(payload), False)

            upload_url = self._checkpoint_store.get_upload_url(lease)
            if upload_url is None:
                upload_url = self._create_tus_session(key, payload)
                self._checkpoint_store.save_session(
                    lease,
                    upload_url,
                    datetime.now(UTC) + timedelta(hours=23, minutes=45),
                )

            upload_parts = urllib.parse.urlsplit(upload_url)
            base_parts = urllib.parse.urlsplit(self._tus_base_url())
            if (
                upload_parts.scheme != "https"
                or upload_parts.netloc != base_parts.netloc
                or not upload_parts.path.startswith("/storage/v1/upload/resumable/")
            ):
                raise TusCheckpointIntegrityError("checkpoint TUS URL does not match the configured storage host")

            # Always reconcile with the provider before sending bytes: a process may
            # have died after a PATCH committed but before its DB offset was stored.
            self._checkpoint_store.renew(lease)
            offset = self._head_tus_offset(upload_url, len(payload))
            if offset is None:
                if self._verify_completed_object(key, digest, len(payload)):
                    self._checkpoint_store.mark_complete(lease)
                    return StoredObject(key, digest, len(payload), False)
                self._checkpoint_store.reset_expired_session(lease)
                upload_url = self._create_tus_session(key, payload)
                self._checkpoint_store.save_session(
                    lease,
                    upload_url,
                    datetime.now(UTC) + timedelta(hours=23, minutes=45),
                )
                offset = self._head_tus_offset(upload_url, len(payload))
                if offset is None:
                    raise ObjectStoreError("new Supabase TUS session was not visible after creation")

            if offset > len(payload):
                raise ObjectIntegrityError("Supabase TUS server offset exceeds the expected object size")
            self._checkpoint_store.record_offset(lease, offset)

            chunk_size = 6 * 1024 * 1024
            retries = 5
            while offset < len(payload):
                self._checkpoint_store.renew(lease)
                chunk = payload[offset : offset + chunk_size]
                try:
                    patch_status, patch_body, patch_headers = self._tus_request(
                        upload_url,
                        "PATCH",
                        body=chunk,
                        headers={
                            "Content-Type": "application/offset+octet-stream",
                            "Upload-Offset": str(offset),
                        },
                    )
                    if patch_status == 204:
                        reported = patch_headers.get("Upload-Offset") or patch_headers.get("upload-offset")
                        if reported is None:
                            raise ObjectStoreError("Supabase TUS response omitted Upload-Offset")
                        next_offset = int(reported)
                        if next_offset != offset + len(chunk):
                            raise ObjectStoreError("Supabase TUS response returned an unexpected upload offset")
                        self._checkpoint_store.record_offset(lease, next_offset)
                        offset = next_offset
                        continue
                    if patch_status in {401, 403}:
                        raise ObjectStoreAuthorizationError(
                            f"Supabase Storage resumable PATCH rejected ({patch_status})"
                        )
                    if patch_status not in {409, 423, 500, 502, 503, 504}:
                        raise ObjectStoreError(
                            f"Supabase Storage resumable PATCH failed ({patch_status}): {self._error_detail(patch_body)}"
                        )
                    if retries <= 0:
                        raise ObjectStoreError("Supabase TUS upload exhausted retries after transient HTTP failures")
                    retries -= 1
                except ObjectStoreAuthorizationError:
                    raise
                except (ObjectStoreError, ValueError):
                    if retries <= 0:
                        raise
                    retries -= 1

                # The PATCH may have committed despite a lost response. HEAD is the
                # authoritative remote cursor and also recovers after process restart.
                self._checkpoint_store.renew(lease)
                remote_offset = self._head_tus_offset(upload_url, len(payload))
                if remote_offset is None:
                    if self._verify_completed_object(key, digest, len(payload)):
                        self._checkpoint_store.mark_complete(lease)
                        return StoredObject(key, digest, len(payload), False)
                    raise ObjectStoreError("Supabase TUS session expired before the object was finalized")
                if remote_offset < offset or remote_offset > len(payload):
                    raise ObjectIntegrityError("Supabase TUS remote offset is outside the expected range")
                self._checkpoint_store.record_offset(lease, remote_offset)
                offset = remote_offset

            if not self._verify_completed_object(key, digest, len(payload)):
                raise ObjectStoreError("Supabase TUS completed all bytes but the final object is not readable")
            self._checkpoint_store.mark_complete(lease)
            return StoredObject(key, digest, len(payload), True)
        except Exception as exc:
            try:
                self._checkpoint_store.release(lease, exc)
            except TusCheckpointLost:
                pass
            raise

    def put_if_absent(self, key: str, payload: bytes) -> StoredObject:
        """Create an object once; large objects use resumable TUS uploads."""
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("object payload must be non-empty bytes")
        digest = hashlib.sha256(payload).hexdigest()
        if len(payload) > 6 * 1024 * 1024:
            return self._put_resumable(key, payload, digest)
        status, body, response_headers = self._request(
            "POST",
            key,
            body=payload,
            headers={
                "Content-Type": "application/octet-stream",
                "Cache-Control": "no-store",
                "x-upsert": "false",
            },
        )
        if 200 <= status < 300:
            return StoredObject(key, digest, len(payload), True, response_headers.get("ETag"))
        detail = self._error_detail(body)
        response_text = body.decode(errors="ignore")
        if status == 400 and (
            "Duplicate" in response_text
            or "KeyAlreadyExists" in response_text
            or "already exists" in detail.lower()
        ):
            existing = self.get(key)
            existing_digest = hashlib.sha256(existing).hexdigest()
            if existing_digest != digest:
                raise ObjectConflictError("immutable object key already contains different bytes")
            return StoredObject(key, digest, len(existing), False)
        if status in {401, 403}:
            raise ObjectStoreAuthorizationError(f"Supabase Storage rejected upload ({status}): {detail}")
        raise ObjectStoreError(f"Supabase Storage upload failed ({status}): {detail}")

    def get(self, key: str, *, expected_sha256: str | None = None) -> bytes:
        """Download an object and optionally verify its expected SHA-256 digest."""
        status, body, _ = self._request("GET", key)
        if status == 404:
            raise ObjectNotFoundError("object not found")
        if status in {401, 403}:
            raise ObjectStoreAuthorizationError(f"Supabase Storage rejected download ({status})")
        if not 200 <= status < 300:
            raise ObjectStoreError(f"Supabase Storage download failed ({status})")
        if expected_sha256 is not None:
            if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
                raise ValueError("expected_sha256 must be a lowercase SHA-256 digest")
            actual = hashlib.sha256(body).hexdigest()
            if actual != expected_sha256:
                raise ObjectIntegrityError("downloaded object SHA-256 does not match manifest")
        return body
