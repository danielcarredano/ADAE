from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

import pytest

from ada_ledger.revocation_delivery import (
    ConsumerDeliveryResult,
    RevocationWorkerService,
    RevocationWorkerTenantResult,
)


@dataclass
class StubTenantWorker:
    result: tuple[ConsumerDeliveryResult, ...] = ()
    error: Exception | None = None
    stop_event: asyncio.Event | None = None
    calls: list[dict[str, Any]] = field(default_factory=list)

    async def deliver_pending(self, **kwargs):
        self.calls.append(kwargs)
        if self.stop_event is not None:
            self.stop_event.set()
        if self.error is not None:
            raise self.error
        return self.result


def consumer_result(tenant_id: str, *, attempted: int = 1, fresh: bool = True):
    return ConsumerDeliveryResult(
        tenant_id=tenant_id,
        consumer_id="consumer-a",
        attempted=attempted,
        acknowledged=attempted if fresh else 0,
        retried=0,
        dead_lettered=0,
        current_epoch=attempted,
        acknowledged_epoch=attempted if fresh else 0,
        is_fresh=fresh,
    )


def test_run_once_isolates_tenant_failure_and_uses_stable_worker_identity():
    healthy = StubTenantWorker(result=(consumer_result("tenant-a"),))
    offline = StubTenantWorker(error=OSError("database temporarily unavailable"))
    service = RevocationWorkerService(
        tenant_workers={"tenant-a": healthy, "tenant-b": offline},
        worker_id="service-worker-instance-01",
        batch_size_per_consumer=7,
        lease_seconds=90,
        max_concurrent_tenants=1,
    )

    results = asyncio.run(service.run_once())

    assert [item.tenant_id for item in results] == ["tenant-a", "tenant-b"]
    assert results[0].attempted == 1
    assert results[0].acknowledged == 1
    assert results[0].all_consumers_fresh is True
    assert results[0].error_code is None
    assert results[1].consumer_results is None
    assert results[1].error_code == "oserror"
    assert len(results[1].error_digest or "") == 64
    assert "database temporarily unavailable" not in (results[1].error_digest or "")
    assert healthy.calls[0] == {
        "tenant_id": "tenant-a",
        "limit_per_consumer": 7,
        "lease_seconds": 90,
        "worker_id": "service-worker-instance-01",
    }
    assert offline.calls[0]["worker_id"] == "service-worker-instance-01"


def test_run_forever_stops_cleanly_when_host_sets_stop_event():
    stop_event = asyncio.Event()
    worker = StubTenantWorker(result=(consumer_result("tenant-a", attempted=0),), stop_event=stop_event)
    service = RevocationWorkerService(
        tenant_workers={"tenant-a": worker},
        worker_id="graceful-stop-worker",
        poll_interval_seconds=0.05,
        idle_poll_interval_seconds=0.1,
    )
    observed: list[tuple[RevocationWorkerTenantResult, ...]] = []

    async def observe(cycle):
        observed.append(cycle)

    asyncio.run(service.run_forever(stop_event=stop_event, on_cycle=observe))

    assert stop_event.is_set()
    assert len(worker.calls) == 1
    assert len(observed) == 1
    assert observed[0][0].attempted == 0


def test_worker_service_rejects_invalid_runtime_configuration():
    worker = StubTenantWorker()
    with pytest.raises(ValueError, match="tenant worker"):
        RevocationWorkerService(tenant_workers={})
    with pytest.raises(ValueError, match="max_concurrent_tenants"):
        RevocationWorkerService(tenant_workers={"tenant-a": worker}, max_concurrent_tenants=0)
    with pytest.raises(ValueError, match="poll_interval_seconds"):
        RevocationWorkerService(tenant_workers={"tenant-a": worker}, poll_interval_seconds=0)
    with pytest.raises(ValueError, match="worker_id"):
        RevocationWorkerService(tenant_workers={"tenant-a": worker}, worker_id="bad worker id")
