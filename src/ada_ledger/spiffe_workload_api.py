from __future__ import annotations

import asyncio
import copy
import stat
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Self

from .canonical_json import parse_json_strict
from .interop import parse_spiffe_id


class SpiffeWorkloadApiError(RuntimeError):
    """The local SPIFFE Workload API could not provide fresh, trusted identity material."""


class SpiffeWorkloadApiClient:
    """Async client for the standard SPIFFE Workload API over a Unix socket.

    JWT bundle responses are complete snapshots per the SPIFFE Workload API
    contract. Each streamed response replaces the prior snapshot atomically;
    entries are never merged. A disconnected stream is tolerated only while
    the last accepted snapshot remains inside the configured freshness window.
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
    ) -> None:
        identity = parse_spiffe_id(spiffe_id)
        if not identity.path:
            raise ValueError("SPIRE Workload API client identity must include a workload path")
        if not isinstance(socket_path, (str, Path)) or not str(socket_path):
            raise ValueError("SPIFFE Workload API socket path is required")
        path = Path(socket_path)
        if not path.is_absolute():
            raise ValueError("SPIFFE Workload API socket path must be absolute")
        for value, label, lower, upper in (
            (bundle_max_age_seconds, "bundle_max_age_seconds", 0.1, 300.0),
            (rpc_timeout_seconds, "rpc_timeout_seconds", 0.1, 30.0),
            (reconnect_min_seconds, "reconnect_min_seconds", 0.05, 10.0),
            (reconnect_max_seconds, "reconnect_max_seconds", 0.1, 60.0),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not lower <= value <= upper:
                raise ValueError(f"{label} must be between {lower} and {upper}")
        if reconnect_min_seconds > reconnect_max_seconds:
            raise ValueError("reconnect_min_seconds must not exceed reconnect_max_seconds")
        self.socket_path = path
        self.spiffe_id = identity.value
        self.trust_domain = identity.trust_domain
        self.bundle_max_age_seconds = float(bundle_max_age_seconds)
        self.rpc_timeout_seconds = float(rpc_timeout_seconds)
        self.reconnect_min_seconds = float(reconnect_min_seconds)
        self.reconnect_max_seconds = float(reconnect_max_seconds)
        self._monotonic = monotonic
        self._channel: Any | None = None
        self._stub: Any | None = None
        self._bundle_task: asyncio.Task[None] | None = None
        self._bundle_ready = asyncio.Event()
        self._bundle: Mapping[str, Any] | None = None
        self._bundle_received_at: float | None = None
        self._closed = False
        self._last_stream_error: str | None = None

    async def start(self) -> None:
        if self._channel is not None:
            return
        try:
            import grpc

            from ._spiffe_proto import workloadapi_pb2_grpc
        except ImportError as exc:  # pragma: no cover - covered by missing-extra test
            raise SpiffeWorkloadApiError("install ADAE with the [spire] extra to use the SPIFFE Workload API") from exc
        try:
            info = self.socket_path.lstat()
        except OSError as exc:
            raise SpiffeWorkloadApiError("SPIFFE Workload API Unix socket is unavailable") from exc
        if not stat.S_ISSOCK(info.st_mode):
            raise SpiffeWorkloadApiError("SPIFFE Workload API endpoint must be a Unix-domain socket")
        try:
            self._channel = grpc.aio.insecure_channel(f"unix://{self.socket_path}")
            self._stub = workloadapi_pb2_grpc.SpiffeWorkloadAPIStub(self._channel)
            self._closed = False
            self._bundle_task = asyncio.create_task(self._watch_jwt_bundles(), name="adae-spiffe-jwt-bundles")
            await asyncio.wait_for(self._bundle_ready.wait(), timeout=self.rpc_timeout_seconds)
            self.get_bundle(self.trust_domain)
        except Exception as exc:
            await self.close()
            if isinstance(exc, SpiffeWorkloadApiError):
                raise
            raise SpiffeWorkloadApiError("SPIFFE Workload API did not provide an initial fresh JWT trust bundle") from exc

    async def _watch_jwt_bundles(self) -> None:
        try:
            from ._spiffe_proto import workloadapi_pb2
        except ImportError as exc:  # pragma: no cover
            self._last_stream_error = type(exc).__name__
            return
        delay = self.reconnect_min_seconds
        while not self._closed and self._stub is not None:
            try:
                call = self._stub.FetchJWTBundles(
                    workloadapi_pb2.JWTBundlesRequest(),
                    metadata=(("workload.spiffe.io", "true"),),
                )
                async for response in call:
                    self._accept_bundle_snapshot(response)
                    delay = self.reconnect_min_seconds
                if not self._closed:
                    raise SpiffeWorkloadApiError("SPIFFE Workload API JWT bundle stream ended")
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - preserve last good snapshot but enforce its max age
                self._last_stream_error = type(exc).__name__
                if self._closed:
                    return
                await asyncio.sleep(delay)
                delay = min(self.reconnect_max_seconds, delay * 2)

    def _accept_bundle_snapshot(self, response: Any) -> None:
        bundle_map = getattr(response, "bundles", None)
        if not isinstance(bundle_map, Mapping) or not bundle_map:
            raise SpiffeWorkloadApiError("SPIFFE Workload API returned an empty JWT bundle snapshot")
        expected_key = f"spiffe://{self.trust_domain}"
        raw_bundle = bundle_map.get(expected_key)
        if not isinstance(raw_bundle, bytes) or not raw_bundle or len(raw_bundle) > 512 * 1024:
            raise SpiffeWorkloadApiError("SPIFFE Workload API snapshot is missing the configured trust-domain bundle")
        try:
            decoded = parse_json_strict(raw_bundle)
        except (ValueError, TypeError) as exc:
            raise SpiffeWorkloadApiError("SPIFFE JWT bundle is not valid JSON") from exc
        if not isinstance(decoded, Mapping) or not isinstance(decoded.get("keys"), list) or not decoded["keys"]:
            raise SpiffeWorkloadApiError("SPIFFE JWT bundle must contain a non-empty keys array")
        # FetchJWTBundles is a JWT-SVID-only SPIFFE endpoint. Some deployed
        # SPIRE versions omit the otherwise-required JWK `use` member in this
        # endpoint response; scope that omission to this API, while rejecting an
        # explicit non-JWT use value. Generic on-disk SPIFFE bundles remain strict.
        normalized_keys = []
        for jwk in decoded["keys"]:
            if not isinstance(jwk, Mapping):
                raise SpiffeWorkloadApiError("SPIFFE JWT bundle contains a malformed JWK")
            use = jwk.get("use")
            if use is not None and use != "jwt-svid":
                raise SpiffeWorkloadApiError("SPIFFE JWT Workload API bundle contains a key for another SVID type")
            normalized = dict(jwk)
            normalized.setdefault("use", "jwt-svid")
            normalized_keys.append(normalized)
        decoded = {**dict(decoded), "keys": normalized_keys}
        # Validate the map keys before accepting a full replacement snapshot.
        for trust_domain_id, value in bundle_map.items():
            if not isinstance(trust_domain_id, str):
                raise SpiffeWorkloadApiError("SPIFFE JWT bundle map contains an invalid trust-domain key")
            try:
                parsed = parse_spiffe_id(trust_domain_id)
            except ValueError as exc:
                raise SpiffeWorkloadApiError("SPIFFE JWT bundle map contains an invalid trust-domain ID") from exc
            if parsed.path or not isinstance(value, bytes) or not value or len(value) > 512 * 1024:
                raise SpiffeWorkloadApiError("SPIFFE JWT bundle map contains an invalid domain bundle")
        self._bundle = copy.deepcopy(dict(decoded))
        self._bundle_received_at = self._monotonic()
        self._last_stream_error = None
        self._bundle_ready.set()

    def get_bundle(self, trust_domain: str) -> Mapping[str, Any]:
        if trust_domain != self.trust_domain:
            raise SpiffeWorkloadApiError("requested SPIFFE trust domain is not configured on this Workload API client")
        if self._bundle is None or self._bundle_received_at is None:
            raise SpiffeWorkloadApiError("SPIFFE JWT trust bundle has not been initialized")
        age = self._monotonic() - self._bundle_received_at
        if age < 0 or age > self.bundle_max_age_seconds:
            raise SpiffeWorkloadApiError("SPIFFE JWT trust bundle is stale; authorization is unavailable")
        return copy.deepcopy(dict(self._bundle))

    async def fetch(self, *, audience: str) -> tuple[str, Mapping[str, Any]]:
        if self._stub is None or self._closed:
            raise SpiffeWorkloadApiError("SPIFFE Workload API client is not started")
        if not isinstance(audience, str) or not audience or len(audience) > 1024:
            raise ValueError("JWT-SVID audience must be a non-empty string")
        try:
            from ._spiffe_proto import workloadapi_pb2
            response = await self._stub.FetchJWTSVID(
                workloadapi_pb2.JWTSVIDRequest(audience=[audience], spiffe_id=self.spiffe_id),
                timeout=self.rpc_timeout_seconds,
                metadata=(("workload.spiffe.io", "true"),),
            )
        except Exception as exc:
            raise SpiffeWorkloadApiError("SPIFFE Workload API could not fetch the requested JWT-SVID") from exc
        matches = [item for item in response.svids if item.spiffe_id == self.spiffe_id]
        if len(matches) != 1 or not matches[0].svid:
            raise SpiffeWorkloadApiError("SPIFFE Workload API did not return exactly one JWT-SVID for the configured workload")
        return matches[0].svid, self.get_bundle(self.trust_domain)

    async def close(self) -> None:
        self._closed = True
        task = self._bundle_task
        self._bundle_task = None
        if task is not None:
            task.cancel()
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
