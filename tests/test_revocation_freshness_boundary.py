from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from ada_ledger.revocation_delivery import (
    REVOCATION_AVAILABILITY_CLASS,
    REVOCATION_STALE,
    REVOCATION_STATUS_UNKNOWN,
    REVOCATION_UNREACHABLE,
    RevocationFreshnessError,
    RevocationFreshnessStatus,
    RevocationStatusStaleError,
    RevocationStatusUnreachableError,
)

NOW = datetime(2026, 12, 2, 12, 0, 0, tzinfo=UTC)


def _status(*, age_seconds: int, **overrides) -> RevocationFreshnessStatus:
    values = {
        "tenant_id": "tenant-1",
        "consumer_id": "consumer-a",
        "current_epoch": 7,
        "acknowledged_epoch": 7,
        "latest_event_digest": hashlib.sha256(b"head").hexdigest(),
        "checked_at": NOW - timedelta(seconds=age_seconds),
        "history_integrity_ok": True,
        "pending_epoch": None,
        "last_ack_received_at": None,
    }
    values.update(overrides)
    return RevocationFreshnessStatus(**values)


@pytest.mark.parametrize("max_age", [5, 300])
def test_age_one_below_max_is_fresh(max_age):
    _status(age_seconds=max_age - 1).assert_fresh(max_cache_age_seconds=max_age, now=NOW)


@pytest.mark.parametrize("max_age", [5, 300])
@pytest.mark.parametrize("offset", [0, 1])
def test_age_at_or_beyond_max_is_stale(max_age, offset):
    with pytest.raises(RevocationStatusStaleError) as caught:
        _status(age_seconds=max_age + offset).assert_fresh(max_cache_age_seconds=max_age, now=NOW)
    assert caught.value.reason_code == REVOCATION_STALE
    assert caught.value.outcome_class == REVOCATION_AVAILABILITY_CLASS
    assert isinstance(caught.value, RevocationFreshnessError)


def test_zero_max_age_never_counts_as_fresh():
    with pytest.raises(RevocationStatusStaleError):
        _status(age_seconds=0).assert_fresh(max_cache_age_seconds=0, now=NOW)


def test_acknowledgement_lag_is_stale():
    with pytest.raises(RevocationStatusStaleError) as caught:
        _status(age_seconds=1, acknowledged_epoch=6).assert_fresh(now=NOW)
    assert caught.value.reason_code == REVOCATION_STALE


def test_unreachable_refresh_takes_precedence_over_stale():
    with pytest.raises(RevocationStatusUnreachableError) as caught:
        _status(age_seconds=5).assert_fresh(
            max_cache_age_seconds=5, now=NOW, refresh_reachable=False
        )
    assert caught.value.reason_code == REVOCATION_UNREACHABLE
    assert caught.value.outcome_class == REVOCATION_AVAILABILITY_CLASS


def test_unreachable_refresh_does_not_reject_a_fresh_status():
    _status(age_seconds=4).assert_fresh(
        max_cache_age_seconds=5, now=NOW, refresh_reachable=False
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"history_integrity_ok": False},
        {"acknowledged_epoch": 8},
        {"current_epoch": -1, "acknowledged_epoch": -1},
        {"latest_event_digest": "g" * 64},
        {"current_epoch": 0, "acknowledged_epoch": 0, "latest_event_digest": "a" * 64},
    ],
)
def test_malformed_or_inconsistent_status_is_status_unknown(overrides):
    with pytest.raises(RevocationFreshnessError) as caught:
        _status(age_seconds=1, **overrides).assert_fresh(now=NOW, refresh_reachable=False)
    assert caught.value.reason_code == REVOCATION_STATUS_UNKNOWN
    assert caught.value.outcome_class == REVOCATION_AVAILABILITY_CLASS
    assert not isinstance(caught.value, (RevocationStatusStaleError, RevocationStatusUnreachableError))


def test_future_dated_status_is_status_unknown():
    with pytest.raises(RevocationFreshnessError) as caught:
        _status(age_seconds=-60).assert_fresh(now=NOW)
    assert caught.value.reason_code == REVOCATION_STATUS_UNKNOWN


def test_reason_codes_are_distinct_and_unknown_codes_are_refused():
    assert len({REVOCATION_STALE, REVOCATION_UNREACHABLE, REVOCATION_STATUS_UNKNOWN}) == 3
    assert RevocationFreshnessError("x").reason_code == REVOCATION_STATUS_UNKNOWN
    with pytest.raises(ValueError):
        RevocationFreshnessError("x", reason_code="revoked")


def test_refresh_reachable_must_be_boolean():
    with pytest.raises(TypeError):
        _status(age_seconds=1).assert_fresh(now=NOW, refresh_reachable=1)


@pytest.mark.parametrize("age", [-30, -1, 0])
def test_zero_max_disallows_even_clock_skew_adjusted_cache(age):
    status = _status(age_seconds=age)
    status.assert_fresh(now=NOW, max_cache_age_seconds=1)
    with pytest.raises(RevocationStatusStaleError):
        status.assert_fresh(now=NOW, max_cache_age_seconds=0)
