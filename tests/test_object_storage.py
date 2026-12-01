from __future__ import annotations

import hashlib
import json
import urllib.error
import uuid
from datetime import UTC, datetime, timedelta
from email.message import Message

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ada_ledger.object_storage import (
    ObjectConflictError,
    ObjectIntegrityError,
    ObjectNotFoundError,
    ObjectStoreAuthorizationError,
    ObjectStoreError,
    StoredObject,
    SupabaseObjectStore,
)
from ada_ledger.tus_checkpoints import (
    PostgresTusCheckpointStore,
    TusCheckpointBusy,
    TusCheckpointConflict,
    TusUploadLease,
)


class FakeResponse:
    def __init__(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None):
        self.status = status
        self._body = body
        self.headers = Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self):
        return self._body



class MemoryCheckpointStore:
    """Shared durable-state fixture; a new instance models a restarted worker."""

    def __init__(self, rows=None, key: bytes = b"k" * 32):
        self.rows = rows if rows is not None else {}
        self.key = key
        self.lease_seconds = 300

    def acquire(self, *, tenant_id, bucket_id, object_key, payload_sha256, payload_bytes, owner_id):
        identity = (bucket_id, object_key)
        row = self.rows.get(identity)
        if row is None:
            row = {
                "id": uuid.uuid4(), "tenant": tenant_id, "bucket": bucket_id, "key": object_key,
                "digest": payload_sha256, "bytes": payload_bytes, "offset": 0, "state": "preparing",
                "ciphertext": None, "nonce": None, "expires": None, "owner": None,
                "lease_expires": None, "fence": 0,
            }
            self.rows[identity] = row
        if (row["tenant"], row["digest"], row["bytes"]) != (tenant_id, payload_sha256, payload_bytes):
            raise TusCheckpointConflict("same object key with conflicting content")
        if row["state"] == "complete":
            return self._lease(row, owner_id)
        now = datetime.now(UTC)
        if row["owner"] is not None and row["lease_expires"] > now and row["owner"] != owner_id:
            raise TusCheckpointBusy("lease held")
        if row["expires"] is not None and row["expires"] <= now:
            row.update(state="preparing", offset=0, ciphertext=None, nonce=None, expires=None)
        row.update(owner=owner_id, lease_expires=now + timedelta(seconds=self.lease_seconds), fence=row["fence"] + 1)
        return self._lease(row, owner_id)

    def _lease(self, row, owner_id):
        return TusUploadLease(
            row["id"], row["tenant"], row["bucket"], row["key"], row["digest"], row["bytes"],
            owner_id, row["fence"], row["offset"], row["state"], row["ciphertext"] is not None, row["expires"],
        )

    def _row(self, lease):
        row = self.rows[(lease.bucket_id, lease.object_key)]
        if row["owner"] != lease.owner_id or row["fence"] != lease.fence:
            from ada_ledger.tus_checkpoints import TusCheckpointLost
            raise TusCheckpointLost("fenced")
        return row

    def renew(self, lease):
        self._row(lease)["lease_expires"] = datetime.now(UTC) + timedelta(seconds=self.lease_seconds)

    def save_session(self, lease, upload_url, expires_at):
        row = self._row(lease)
        nonce = uuid.uuid4().bytes[:12]
        aad = PostgresTusCheckpointStore._aad(
            lease.tenant_id, lease.bucket_id, lease.object_key, lease.payload_sha256, lease.payload_bytes
        )
        row.update(
            ciphertext=AESGCM(self.key).encrypt(nonce, upload_url.encode(), aad),
            nonce=nonce, expires=expires_at, state="uploading", offset=0,
        )

    def get_upload_url(self, lease):
        row = self._row(lease)
        if row["ciphertext"] is None:
            return None
        aad = PostgresTusCheckpointStore._aad(
            lease.tenant_id, lease.bucket_id, lease.object_key, lease.payload_sha256, lease.payload_bytes
        )
        return AESGCM(self.key).decrypt(row["nonce"], row["ciphertext"], aad).decode()

    def record_offset(self, lease, offset):
        row = self._row(lease)
        if offset < row["offset"] or offset > row["bytes"]:
            raise ValueError("invalid offset")
        row["offset"] = offset
        self.renew(lease)

    def reset_expired_session(self, lease):
        row = self._row(lease)
        row.update(state="preparing", ciphertext=None, nonce=None, expires=None, offset=0)
        self.renew(lease)

    def mark_complete(self, lease):
        row = self._row(lease)
        row.update(
            state="complete", offset=row["bytes"], ciphertext=None, nonce=None,
            owner=None, lease_expires=None,
        )

    def release(self, lease, error=None):
        row = self.rows[(lease.bucket_id, lease.object_key)]
        if row["owner"] == lease.owner_id and row["fence"] == lease.fence:
            row.update(owner=None, lease_expires=None)


def _store(responses):
    calls = []

    def opener(request, timeout):
        calls.append((request, timeout))
        result = responses.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    return SupabaseObjectStore(
        "https://project.supabase.co", "public-key", "server-token", opener=opener
    ), calls


def test_content_key_is_tenant_scoped_and_content_addressed():
    payload = b"encrypted backup bytes"
    key = SupabaseObjectStore.content_key("tenant-a", "basebackup", payload)
    digest = hashlib.sha256(payload).hexdigest()
    assert key == f"v1/tenant-a/{digest[:2]}/{digest}/basebackup.enc"
    assert SupabaseObjectStore.content_key("tenant-b", "basebackup", payload) != key
    assert SupabaseObjectStore.content_key("tenant-a", "basebackup", payload) == key


@pytest.mark.parametrize("tenant,artifact", [("../x", "a"), ("tenant", "../a"), ("", "a"), ("tenant", "")])
def test_content_key_rejects_path_traversal_and_empty_identifiers(tenant, artifact):
    with pytest.raises(ValueError):
        SupabaseObjectStore.content_key(tenant, artifact, b"payload")


def test_upload_is_create_only_and_never_requests_upsert():
    store, calls = _store([FakeResponse(200, b'{"Key":"bucket/key"}', {"ETag": '"abc"'})])
    result = store.put_if_absent("v1/tenant/a.enc", b"ciphertext")
    assert result == StoredObject("v1/tenant/a.enc", hashlib.sha256(b"ciphertext").hexdigest(), 10, True, '"abc"')
    request, timeout = calls[0]
    assert request.get_method() == "POST"
    assert request.get_header("X-upsert") == "false"
    assert request.get_header("Authorization") == "Bearer server-token"
    assert timeout == 30.0


def test_duplicate_upload_is_idempotent_when_existing_bytes_match():
    duplicate = json.dumps({"statusCode": "409", "error": "Duplicate", "message": "The resource already exists"}).encode()
    store, calls = _store([FakeResponse(400, duplicate), FakeResponse(200, b"ciphertext")])
    result = store.put_if_absent("v1/tenant/a.enc", b"ciphertext")
    assert result.created is False
    assert len(calls) == 2
    assert calls[1][0].get_method() == "GET"


def test_duplicate_upload_with_different_bytes_is_conflict():
    duplicate = b'{"statusCode":"409","error":"Duplicate","message":"The resource already exists"}'
    store, _ = _store([FakeResponse(400, duplicate), FakeResponse(200, b"old-bytes")])
    with pytest.raises(ObjectConflictError):
        store.put_if_absent("v1/tenant/a.enc", b"new-bytes")


def test_download_verifies_sha256():
    payload = b"ciphertext"
    store, calls = _store([FakeResponse(200, payload)])
    assert store.get("v1/tenant/a.enc", expected_sha256=hashlib.sha256(payload).hexdigest()) == payload
    assert calls[0][0].get_method() == "GET"


def test_download_rejects_hash_mismatch():
    store, _ = _store([FakeResponse(200, b"tampered")])
    with pytest.raises(ObjectIntegrityError):
        store.get("v1/tenant/a.enc", expected_sha256=hashlib.sha256(b"expected").hexdigest())


def test_download_maps_missing_and_authorization_errors():
    store, _ = _store([FakeResponse(404), FakeResponse(403, b'{"message":"denied"}')])
    with pytest.raises(ObjectNotFoundError):
        store.get("v1/missing.enc")
    with pytest.raises(ObjectStoreAuthorizationError):
        store.get("v1/private.enc")


def test_object_keys_reject_traversal_and_quote_segments():
    store, calls = _store([FakeResponse(200, b"ok")])
    store.get("v1/tenant name/file.enc")
    assert "/tenant%20name/" in calls[0][0].full_url
    for key in ("../secret", "/absolute", "v1//bad", "v1/../bad", "v1\\\\bad"):
        with pytest.raises(ValueError):
            store.get(key)


def test_upload_rejects_empty_payload_and_invalid_bucket():
    with pytest.raises(ValueError, match="non-empty"):
        _store([])[0].put_if_absent("v1/a.enc", b"")
    with pytest.raises(ValueError, match="bucket"):
        SupabaseObjectStore("https://project.supabase.co", "key", "token", bucket="bad_bucket")


def test_transport_failure_does_not_leak_credentials():
    failure = urllib.error.URLError("connection reset")
    store, _ = _store([failure])
    with pytest.raises(Exception) as exc:
        store.get("v1/tenant/a.enc")
    assert "server-token" not in str(exc.value)


def test_anonymous_rls_mode_omits_authorization_header():
    store, calls = _store([FakeResponse(200, b"ok")])
    store._storage_token = None
    store.get("v1/tenant/a.enc")
    assert calls[0][0].get_header("Authorization") is None


def test_adapter_intentionally_has_no_mutation_delete_surface():
    store, _ = _store([])
    assert not hasattr(store, "delete")
    assert not hasattr(store, "overwrite")


def test_from_env_requires_project_and_api_key_but_not_server_token(monkeypatch):
    monkeypatch.setenv("ADAE_SUPABASE_URL", "https://project.supabase.co")
    monkeypatch.setenv("ADAE_SUPABASE_API_KEY", "publishable-key")
    monkeypatch.delenv("ADAE_SUPABASE_STORAGE_TOKEN", raising=False)
    store = SupabaseObjectStore.from_env()
    assert store.bucket == "adae-backup-archive"
    assert store._storage_token is None


def test_content_key_supports_distinct_metadata_suffixes():
    payload = b"signed catalog"
    json_key = SupabaseObjectStore.content_key("tenant-a", "catalog", payload, suffix="json")
    sig_key = SupabaseObjectStore.content_key("tenant-a", "catalog-signature", payload, suffix="sig")
    assert json_key.endswith(".json")
    assert sig_key.endswith(".sig")
    with pytest.raises(ValueError, match="suffix"):
        SupabaseObjectStore.content_key("tenant-a", "catalog", payload, suffix="../bad")


def test_large_upload_uses_tus_and_resumes_after_lost_chunk_response():
    import hashlib

    payload = b"x" * (6 * 1024 * 1024 + 123)
    uploaded = bytearray()
    completed: dict[str, bytes] = {}
    lost_first_patch_response = True
    calls = []
    checkpoints = MemoryCheckpointStore()

    def header(request, name):
        return next((value for key, value in request.header_items() if key.lower() == name.lower()), None)

    def opener(request, timeout):
        nonlocal lost_first_patch_response
        calls.append(request)
        method = request.get_method()
        if method == "POST" and request.full_url.endswith("/storage/v1/upload/resumable"):
            assert request.full_url.startswith("https://project.storage.supabase.co/")
            assert header(request, "Upload-Length") == str(len(payload))
            assert "bucketName " in header(request, "Upload-Metadata")
            assert header(request, "x-upsert") == "false"
            assert header(request, "Authorization") == "Bearer test-jwt"
            assert header(request, "apikey") == "publishable-key"
            return FakeResponse(201, b"", {"Location": "/storage/v1/upload/resumable/session-1"})
        if method == "PATCH":
            assert header(request, "Tus-Resumable") == "1.0.0"
            assert header(request, "Content-Type") == "application/offset+octet-stream"
            offset = int(header(request, "Upload-Offset"))
            assert offset == len(uploaded)
            uploaded.extend(request.data or b"")
            if lost_first_patch_response:
                lost_first_patch_response = False
                raise urllib.error.URLError("simulated response lost after server commit")
            if len(uploaded) == len(payload):
                completed["v1/tenant/object.enc"] = bytes(uploaded)
            return FakeResponse(204, b"", {"Upload-Offset": str(len(uploaded))})
        if method == "HEAD":
            return FakeResponse(
                200, b"", {"Upload-Offset": str(len(uploaded)), "Upload-Length": str(len(payload))}
            )
        if method == "GET" and "/storage/v1/object/" in request.full_url:
            if "object.enc" in request.full_url and len(uploaded) == len(payload):
                return FakeResponse(200, bytes(uploaded))
            return FakeResponse(404)
        raise AssertionError(f"unexpected request: {method} {request.full_url}")

    store = SupabaseObjectStore(
        "https://project.supabase.co", "publishable-key", storage_token="test-jwt",
        opener=opener, checkpoint_store=checkpoints
    )
    result = store.put_if_absent("v1/tenant/object.enc", payload)
    assert result.sha256 == hashlib.sha256(payload).hexdigest()
    assert result.size_bytes == len(payload)
    assert bytes(uploaded) == payload
    assert len(completed) == 1
    assert any(request.get_method() == "HEAD" for request in calls)
    row = next(iter(checkpoints.rows.values()))
    assert row["state"] == "complete"
    assert row["ciphertext"] is None


def test_tus_upload_rejects_an_untrusted_location_before_sending_chunks():
    calls = []

    def opener(request, timeout):
        calls.append(request)
        if request.get_method() == "GET":
            return FakeResponse(404)
        return FakeResponse(201, b"", {"Location": "https://attacker.invalid/collect"})

    store = SupabaseObjectStore(
        "https://project.supabase.co", "publishable-key", storage_token="test-jwt",
        opener=opener, checkpoint_store=MemoryCheckpointStore()
    )
    with pytest.raises(ObjectStoreError, match="unsafe resumable upload location"):
        store.put_if_absent("v1/tenant/object.enc", b"x" * (6 * 1024 * 1024 + 1))
    assert len(calls) == 2


def test_large_tus_upload_requires_a_bearer_jwt_before_network_access():
    calls = []

    def opener(request, timeout):
        calls.append(request)
        raise AssertionError("network must not be called without a bearer JWT")

    store = SupabaseObjectStore("https://project.supabase.co", "publishable-key", opener=opener)
    with pytest.raises(ObjectStoreAuthorizationError, match="ADAE_SUPABASE_STORAGE_TOKEN"):
        store.put_if_absent("v1/tenant/object.enc", b"x" * (6 * 1024 * 1024 + 1))
    assert calls == []


def test_large_upload_refuses_ephemeral_session_state():
    store = SupabaseObjectStore("https://project.supabase.co", "publishable-key", storage_token="test-jwt")
    with pytest.raises(ObjectStoreError, match="durable PostgreSQL TUS checkpoint store"):
        store.put_if_absent("v1/tenant/object.enc", b"x" * (6 * 1024 * 1024 + 1))


def test_process_restart_resumes_from_encrypted_tus_session_and_remote_head():
    payload = b"y" * (6 * 1024 * 1024 + 71)
    shared_rows = {}
    first_checkpoints = MemoryCheckpointStore(shared_rows)
    uploaded = bytearray()
    sessions = 0
    first_patch = True

    def header(request, name):
        return next((value for key, value in request.header_items() if key.lower() == name.lower()), None)

    def first_opener(request, timeout):
        nonlocal sessions, first_patch
        method = request.get_method()
        if method == "GET":
            return FakeResponse(404)
        if method == "POST":
            sessions += 1
            return FakeResponse(201, b"", {"Location": "/storage/v1/upload/resumable/crash-session"})
        if method == "HEAD":
            return FakeResponse(
                200, b"", {"Upload-Offset": str(len(uploaded)), "Upload-Length": str(len(payload))}
            )
        if method == "PATCH":
            assert int(header(request, "Upload-Offset")) == len(uploaded)
            uploaded.extend(request.data or b"")
            if first_patch:
                first_patch = False
                raise KeyboardInterrupt("simulated worker process termination after remote chunk commit")
            return FakeResponse(204, b"", {"Upload-Offset": str(len(uploaded))})
        raise AssertionError(method)

    first_worker = SupabaseObjectStore(
        "https://project.supabase.co", "public-key", "test-jwt",
        opener=first_opener, checkpoint_store=first_checkpoints
    )
    with pytest.raises(KeyboardInterrupt):
        first_worker.put_if_absent("v1/tenant/restart.enc", payload)

    saved = next(iter(shared_rows.values()))
    assert saved["ciphertext"] is not None
    assert saved["offset"] == 0  # DB did not see the last PATCH response before the process died.
    assert len(uploaded) == 6 * 1024 * 1024

    # The operating system/worker lease expires; a replacement process opens its own repository.
    saved["lease_expires"] = datetime.now(UTC) - timedelta(seconds=1)
    second_checkpoints = MemoryCheckpointStore(shared_rows)

    def second_opener(request, timeout):
        method = request.get_method()
        if method == "GET":
            if len(uploaded) == len(payload):
                return FakeResponse(200, bytes(uploaded))
            return FakeResponse(404)
        if method == "POST":
            raise AssertionError("restart must reuse the stored TUS session URL")
        if method == "HEAD":
            return FakeResponse(
                200, b"", {"Upload-Offset": str(len(uploaded)), "Upload-Length": str(len(payload))}
            )
        if method == "PATCH":
            offset = int(header(request, "Upload-Offset"))
            assert offset == len(uploaded)
            uploaded.extend(request.data or b"")
            return FakeResponse(204, b"", {"Upload-Offset": str(len(uploaded))})
        raise AssertionError(method)

    restarted_worker = SupabaseObjectStore(
        "https://project.supabase.co", "public-key", "test-jwt",
        opener=second_opener, checkpoint_store=second_checkpoints
    )
    result = restarted_worker.put_if_absent("v1/tenant/restart.enc", payload)
    assert result.sha256 == hashlib.sha256(payload).hexdigest()
    assert bytes(uploaded) == payload
    assert sessions == 1
    assert saved["state"] == "complete"


def test_tus_request_rejects_a_cross_origin_session_url_before_network_access():
    calls = []

    def opener(request, timeout):
        calls.append(request)
        raise AssertionError("untrusted origin must be rejected before network access")

    store = SupabaseObjectStore(
        "https://project.supabase.co", "publishable-key", storage_token="test-jwt", opener=opener
    )
    with pytest.raises(ObjectStoreError, match="outside the trusted HTTPS storage origin"):
        store._tus_request("https://attacker.invalid/session", "HEAD")
    assert calls == []


def test_from_env_does_not_enable_durable_tus_store_from_generic_database_url_alone(monkeypatch):
    monkeypatch.setenv("ADAE_SUPABASE_URL", "https://project.supabase.co")
    monkeypatch.setenv("ADAE_SUPABASE_API_KEY", "publishable-key")
    monkeypatch.setenv("ADAE_DATABASE_URL", "postgresql://app:secret@localhost:5432/adae?sslmode=require")
    monkeypatch.delenv("ADAE_TUS_CHECKPOINT_DATABASE_URL", raising=False)
    monkeypatch.delenv("ADAE_TUS_CHECKPOINT_KEY", raising=False)
    store = SupabaseObjectStore.from_env()
    assert store._checkpoint_store is None
