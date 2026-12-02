# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
import json
from importlib.resources import files
from typing import Any

from .runner import Probe


def _records(count: int = 3) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    epochs: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    previous = None
    for number in range(1, count + 1):
        digest = hashlib.sha256(f"adae-epoch-event-{number}".encode("ascii")).hexdigest()
        epochs.append({"tenant_id": "tenant-1", "epoch": number, "event_digest": digest, "previous_epoch_digest": previous})
        events.append({"tenant_id": "tenant-1", "epoch": number, "event_digest": digest})
        previous = digest
    return epochs, events


def build_revocation_epoch_chain_probes() -> list[Probe]:
    manifest = json.loads(files("adae_conformance").joinpath("revocation_epoch_chain_v1.json").read_text(encoding="utf-8"))
    probes: list[Probe] = []
    for spec in manifest["cases"]:
        epochs, events = _records()
        mutation = spec["mutation"]
        if mutation == "empty":
            epochs, events = [], []
        elif mutation == "single":
            epochs, events = _records(1)
        elif mutation == "valid_three":
            pass
        elif mutation == "gap":
            epochs[2]["epoch"] = 4
            events[2]["epoch"] = 4
        elif mutation == "genesis_previous":
            epochs[0]["previous_epoch_digest"] = "a" * 64
        elif mutation == "broken_link":
            epochs[2]["previous_epoch_digest"] = "b" * 64
        elif mutation == "duplicate_digest":
            epochs[1]["event_digest"] = epochs[0]["event_digest"]
            events[1]["event_digest"] = events[0]["event_digest"]
        elif mutation == "missing_event":
            events.pop()
        elif mutation == "extra_event":
            events.append({"tenant_id": "tenant-1", "epoch": 4, "event_digest": hashlib.sha256(b"extra").hexdigest()})
        elif mutation == "event_digest_mismatch":
            events[1]["event_digest"] = "f" * 64
        elif mutation == "cross_tenant_epoch":
            epochs[1]["tenant_id"] = "tenant-2"
        elif mutation == "cross_tenant_event":
            events[1]["tenant_id"] = "tenant-2"
        elif mutation == "malformed_digest":
            epochs[1]["event_digest"] = "A" * 64
            events[1]["event_digest"] = "A" * 64
        elif mutation == "malformed_previous":
            epochs[2]["previous_epoch_digest"] = "not-a-digest"
        elif mutation == "unsorted":
            epochs[0], epochs[1] = epochs[1], epochs[0]
            events[0], events[1] = events[1], events[0]
        elif mutation == "boolean_epoch":
            epochs[0]["epoch"] = True
        else:
            raise ValueError(f"unknown epoch-chain mutation: {mutation}")
        probes.append(Probe(
            case_id=spec["id"], title=spec["title"], category=spec["category"],
            severity=spec["severity"], expected=spec["expected_decision"],
            requirement=spec["requirement"],
            request={"protocol": manifest["protocol"], "case_id": spec["id"],
                     "operation": "verify_revocation_epoch_chain", "input": {
                         "tenant_id": "tenant-1", "epochs": epochs, "events": events,
                     }},
            suite_id=manifest["suite_id"],
        ))
    return probes
