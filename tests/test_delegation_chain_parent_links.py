# SPDX-License-Identifier: Apache-2.0
"""Each mutated vector should fail one check, not two.

A mutation changes the digest of the envelope it touches. The hop below must
carry the new digest. Otherwise it also fails authority_path and the first
blocking check depends on evaluation order.
"""
from __future__ import annotations

from ada_ledger.delegation import delegation_digest
from adae_conformance.delegation_chain_v1 import build_delegation_chain_probes

SUBSTITUTED = "0" * 64


def test_every_untouched_hop_links_to_its_parent() -> None:
    stale = []
    for probe in build_delegation_chain_probes():
        chain = probe.request["input"]["chain"]
        for index in range(1, len(chain)):
            parent_digest = chain[index]["payload"].get("parent_digest")
            if parent_digest == SUBSTITUTED:
                continue
            if parent_digest != delegation_digest(chain[index - 1]):
                stale.append((probe.case_id, index))
    assert stale == []
