"""Regenerate conformance/commit-record-v1/vectors.json deterministically.

Status: alpha. Superseded. The shared set is the five commit-record vectors in
w3c-cg/agent-identity under test-materials/delegation-continuity. These two are
kept as regression fixtures for the reference code.

Run: python tools/commit_record/generate.py [--check]
With --check the script exits non-zero if the committed file differs.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ada_ledger.canonical_json import sha256_json
from ada_ledger.commit_record import COMMIT_RECORD_VERSION, sign_commit_record
from ada_ledger.delegation import delegation_digest, sign_delegation
from conformance.keys import FIXED_NOW, fixed_signer

OUT = ROOT / "conformance" / "commit-record-v1" / "vectors.json"
T0 = FIXED_NOW
AUDIENCE = "calendar.example"
ACTION = "calendar.write"
RESOURCE = "calendar:interview/req-1042/slot-3"


def build() -> dict:
    root_key = fixed_signer("commit-vectors:principal", "principal-key")
    agent_a = fixed_signer("commit-vectors:agent-a", "agent-a-key")
    agent_b = fixed_signer("commit-vectors:agent-b", "agent-b-key")
    server = fixed_signer("commit-vectors:resource-server", "calendar-server-key")

    def hop(index, issuer, issuer_kid, delegatee, delegatee_key, parent, signer):
        payload = {
            "version": "adae-delegation/1", "id": f"hop-{index}", "root_id": "hop-0",
            "parent_digest": parent, "hop": index, "issuer": issuer, "issuer_key_id": issuer_kid,
            "delegatee": delegatee, "audience": [AUDIENCE], "actions": [ACTION],
            "resources": [RESOURCE], "not_before": T0 - 1000, "expires_at": T0 + 90 - index,
            "max_hops": 2, "max_calls": 10, "max_spend_minor": 0, "currency": "USD",
            "delegatee_signing_key": delegatee_key.public_jwk(),
        }
        return sign_delegation(payload, signer._private)

    h0 = hop(0, "org:principal", root_key.kid, "agent:a", agent_a, None, root_key)
    h1 = hop(1, "agent:a", agent_a.kid, "agent:b", agent_b, delegation_digest(h0), agent_a)
    chain = [h0, h1]
    digests = [delegation_digest(e) for e in chain]
    invocation = {"actor": "agent:b", "audience": AUDIENCE, "action": ACTION, "resource": RESOURCE,
                  "authority_digest": digests[-1], "t": T0 + 10}
    invocation_digest = sha256_json(invocation)

    def commit(record_id, committed_at):
        return sign_commit_record({
            "version": COMMIT_RECORD_VERSION, "id": record_id, "chain_digests": digests,
            "invocation_digest": invocation_digest, "effect_id": "effect-1", "action": ACTION,
            "resource": RESOURCE, "outcome": "committed", "committer": "service:calendar.example",
            "committer_key_id": server.kid, "committed_at_ms": committed_at * 1000,
            "time_precision_ms": 1000, "log_id": None,
        }, server._private)

    def revocation(jti, target, effective_at):
        return {"jti": jti, "iss": "org:principal", "tenant_id": "tenant", "subject_type": "delegation",
                "subject_digest": target, "reason_code": "revoked", "effective_at": effective_at}

    return {
        "profile": COMMIT_RECORD_VERSION,
        "status": ("superseded. The shared set is the five commit-record vectors in w3c-cg/agent-identity "
                   "test-materials/delegation-continuity. These two are kept as regression fixtures for the "
                   "reference code."),
        "note": ("Synthetic alpha vectors. Mirrors the AMEP delegation-continuity packets "
                 "revoked-between-claim-and-commit and revoked-after-the-action. One AMEP tick is one second "
                 "from receipt_time_unix minus 10. Private test keys are not included."),
        "receipt_time_unix": T0 + 10,
        "expected_root_issuer": "org:principal",
        "expected_audience": AUDIENCE,
        "required_action": ACTION,
        "required_resource": RESOURCE,
        "trusted_root_keys": {root_key.kid: root_key.public_jwk()},
        "trusted_committer_keys": {server.kid: server.public_jwk()},
        "expected_committer": "service:calendar.example",
        "revocation_precision_ms": 1000,
        "delegation_chain": chain,
        "invocation": invocation,
        "invocation_digest": invocation_digest,
        "cases": [
            {
                "id": "revoked-before-commit",
                "description": ("Call received at t=10. Hop 0 revoked at t=15. The resource server commits at t=20. "
                                "Both clocks state 1000 ms precision. The windows do not overlap."),
                "commit_record": commit("commit-1", T0 + 20),
                "revocation": revocation("rev-1", digests[0], T0 + 15),
                "expected": {"order": "commit_after_revocation", "basis": "time"},
            },
            {
                "id": "revoked-after-commit",
                "description": ("Call received at t=10. The resource server commits at t=11. Hop 0 is revoked at "
                                "t=50. Both clocks state 1000 ms precision. The windows do not overlap."),
                "commit_record": commit("commit-2", T0 + 11),
                "revocation": revocation("rev-2", digests[0], T0 + 50),
                "expected": {"order": "commit_before_revocation", "basis": "time"},
            },
        ],
    }


def main(argv: list[str]) -> int:
    text = json.dumps(build(), indent=2, sort_keys=True) + "\n"
    if "--check" in argv:
        if OUT.read_text() != text:
            print("conformance/commit-record-v1/vectors.json is out of date")
            return 1
        print("commit-record-v1 vectors are current")
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
