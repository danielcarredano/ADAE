from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass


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
        return cls(
            required["ADAE_SUPABASE_URL"] or "",
            required["ADAE_SUPABASE_API_KEY"] or "",
            os.environ.get("ADAE_SUPABASE_STORAGE_TOKEN"),
            bucket=os.environ.get("ADAE_SUPABASE_BUCKET", "adae-backup-archive"),
        )

    @staticmethod
    def content_key(tenant_id: str, artifact_id: str, payload: bytes) -> str:
        """Return a deterministic key bound to tenant, artifact and ciphertext hash."""
        safe = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
        if not safe.fullmatch(tenant_id) or tenant_id in {".", ".."}:
            raise ValueError("invalid tenant identifier")
        if not safe.fullmatch(artifact_id) or artifact_id in {".", ".."}:
            raise ValueError("invalid artifact identifier")
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("backup artifact must be non-empty bytes")
        digest = hashlib.sha256(payload).hexdigest()
        return f"v1/{tenant_id}/{digest[:2]}/{digest}/{artifact_id}.enc"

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

    def put_if_absent(self, key: str, payload: bytes) -> StoredObject:
        """Create an object once; identical retries are idempotent, mutations fail."""
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("object payload must be non-empty bytes")
        digest = hashlib.sha256(payload).hexdigest()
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
