# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib

import pytest

from ada_ledger.revocation_delivery import (
    RevocationFreshnessError,
    verify_revocation_epoch_chain,
)


def epoch_rows(count: int = 3):
    rows = []
    events = []
    previous = None
    for epoch in range(1, count + 1):
        digest = hashlib.sha256(f"event-{epoch}".encode()).hexdigest()
        rows.append({
            "tenant_id": "tenant-1", "epoch": epoch,
            "event_digest": digest, "previous_epoch_digest": previous,
        })
        events.append({"tenant_id": "tenant-1", "epoch": epoch, "event_digest": digest})
        previous = digest
    return rows, events


def test_empty_epoch_history_is_a_valid_zero_head():
    result = verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=[], events=[])
    assert result.current_epoch == 0
    assert result.head_digest is None
    assert result.event_count == 0
    assert len(result.chain_digest) == 64


def test_valid_epoch_history_checks_contiguous_links_and_event_parity():
    epochs, events = epoch_rows()
    result = verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events)
    assert result.current_epoch == 3
    assert result.head_digest == epochs[-1]["event_digest"]
    assert result.event_count == 3


def test_epoch_chain_rejects_gaps_and_unordered_rows():
    epochs, events = epoch_rows()
    epochs[2]["epoch"] = 4
    events[2]["epoch"] = 4
    with pytest.raises(RevocationFreshnessError, match="contiguous"):
        verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events)

    epochs, events = epoch_rows()
    epochs[0], epochs[1] = epochs[1], epochs[0]
    events[0], events[1] = events[1], events[0]
    with pytest.raises(RevocationFreshnessError, match="contiguous"):
        verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events)


def test_epoch_chain_rejects_broken_genesis_and_previous_digest_links():
    epochs, events = epoch_rows()
    epochs[0]["previous_epoch_digest"] = "a" * 64
    with pytest.raises(RevocationFreshnessError, match="first epoch"):
        verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events)

    epochs, events = epoch_rows()
    epochs[2]["previous_epoch_digest"] = "b" * 64
    with pytest.raises(RevocationFreshnessError, match="prior event"):
        verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events)


def test_epoch_chain_rejects_duplicate_or_malformed_event_digests():
    epochs, events = epoch_rows()
    epochs[1]["event_digest"] = epochs[0]["event_digest"]
    events[1]["event_digest"] = events[0]["event_digest"]
    with pytest.raises(RevocationFreshnessError, match="duplicate event digest"):
        verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events)

    epochs, events = epoch_rows()
    epochs[1]["event_digest"] = "A" * 64
    events[1]["event_digest"] = "A" * 64
    with pytest.raises(RevocationFreshnessError, match="invalid"):
        verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events)


def test_epoch_chain_rejects_epoch_event_row_count_and_digest_mismatch():
    epochs, events = epoch_rows()
    with pytest.raises(RevocationFreshnessError, match="row counts"):
        verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events[:-1])

    epochs, events = epoch_rows()
    events[1]["event_digest"] = "f" * 64
    with pytest.raises(RevocationFreshnessError, match="does not match"):
        verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events)


def test_epoch_chain_rejects_cross_tenant_rows_and_boolean_epochs():
    epochs, events = epoch_rows()
    events[1]["tenant_id"] = "tenant-2"
    with pytest.raises(RevocationFreshnessError, match="cross-tenant"):
        verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events)

    epochs, events = epoch_rows()
    epochs[0]["epoch"] = True
    with pytest.raises(RevocationFreshnessError, match="contiguous"):
        verify_revocation_epoch_chain(tenant_id="tenant-1", epochs=epochs, events=events)
