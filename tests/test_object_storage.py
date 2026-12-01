from __future__ import annotations

import hashlib
import json
import urllib.error
from email.message import Message

import pytest

from ada_ledger.object_storage import (
    ObjectConflictError,
    ObjectIntegrityError,
    ObjectNotFoundError,
    ObjectStoreAuthorizationError,
    ObjectStoreError,
    StoredObject,
    SupabaseObjectStore,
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
            return FakeResponse(200, b"", {"Upload-Offset": str(len(uploaded))})
        raise AssertionError(f"unexpected request: {method} {request.full_url}")

    store = SupabaseObjectStore(
        "https://project.supabase.co", "publishable-key", storage_token="test-jwt", opener=opener
    )
    result = store.put_if_absent("v1/tenant/object.enc", payload)
    assert result.sha256 == hashlib.sha256(payload).hexdigest()
    assert result.size_bytes == len(payload)
    assert bytes(uploaded) == payload
    assert len(completed) == 1
    assert any(request.get_method() == "HEAD" for request in calls)


def test_tus_upload_rejects_an_untrusted_location_before_sending_chunks():
    calls = []

    def opener(request, timeout):
        calls.append(request)
        return FakeResponse(201, b"", {"Location": "https://attacker.invalid/collect"})

    store = SupabaseObjectStore(
        "https://project.supabase.co", "publishable-key", storage_token="test-jwt", opener=opener
    )
    with pytest.raises(ObjectStoreError, match="unsafe resumable upload location"):
        store.put_if_absent("v1/tenant/object.enc", b"x" * (6 * 1024 * 1024 + 1))
    assert len(calls) == 1


def test_large_tus_upload_requires_a_bearer_jwt_before_network_access():
    calls = []

    def opener(request, timeout):
        calls.append(request)
        raise AssertionError("network must not be called without a bearer JWT")

    store = SupabaseObjectStore("https://project.supabase.co", "publishable-key", opener=opener)
    with pytest.raises(ObjectStoreAuthorizationError, match="ADAE_SUPABASE_STORAGE_TOKEN"):
        store.put_if_absent("v1/tenant/object.enc", b"x" * (6 * 1024 * 1024 + 1))
    assert calls == []
