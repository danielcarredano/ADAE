# SPDX-License-Identifier: Apache-2.0
"""Read AMEP's CoSAI WS4 pattern 4 packets and report what ADAE can say.

Input: a local copy of interop/cosai-ws4-pattern4/ from stafordtituss/amep.
Only its JSON data is read. No AMEP code is run.

ADAE reads two things here.

1. Authorization. The AMEP mandate is mapped to one adae-delegation/1 root
   envelope and checked with ada_ledger.delegation.verify_delegation_chain for
   the invoked action and resource at the invocation time. AMEP's own Ed25519
   proofs are not checked by ADAE: they use AMEP's signing input. The adapter
   re-signs the mapped envelope with an ephemeral test key. The ADAE result is
   therefore a reading of the mapped grant and not of AMEP's signatures.
2. Write completion. ADAE has no record type for a call statement signed by
   another operator. It has no not_executed or rollback record and no receipt
   from the tool's service. ADAE's execution evidence carries only its own
   executor's attempt status. So ADAE makes no claim on completion.

Usage:
    python tools/amep_pattern4/run.py AMEP_DIR AMEP_SHA OUT_JSON

Alpha. One author run. Not independently reviewed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.delegation import (
    DelegationChainError,
    sign_delegation,
    verify_delegation_chain,
)

AUDIENCE = "amep:unspecified-audience"
NO_CLAIM = (
    "ADAE makes no claim. ADAE has no record for a call statement from another operator"
    " (outcome_unknown or not_executed or completed) and no receipt from the tool's service."
)


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": _b64url(raw)}


def _epoch(value: str) -> int:
    return int(datetime.fromisoformat(value).timestamp())


def _authorization(packet: dict) -> dict:
    mandates = packet.get("mandates", [])
    invocations = packet.get("invocations", [])
    if len(mandates) != 1 or len(invocations) != 1:
        return {"adae": "no claim", "reason": "adapter maps exactly one mandate and one invocation"}
    mandate, invocation = mandates[0], invocations[0]
    if invocation.get("authority_ref") != mandate.get("id"):
        return {"adae": "no claim", "reason": "invocation does not reference the mandate"}
    claims = mandate["claims"]
    root_key, agent_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    payload = {
        "version": "adae-delegation/1",
        "id": mandate["id"],
        "root_id": mandate["id"],
        "parent_digest": None,
        "hop": 0,
        "issuer": mandate["principal"],
        "issuer_key_id": "root-key",
        "delegatee": mandate["subject_agent"],
        "audience": [AUDIENCE],
        "actions": list(claims["actions"]),
        "resources": list(claims["resources"]),
        "not_before": _epoch(claims["nbf"]),
        "expires_at": _epoch(claims["exp"]),
        "max_hops": 1,
        "max_calls": 1,
        "max_spend_minor": 0,
        "currency": "USD",
        "delegatee_signing_key": _jwk(agent_key, "agent-key"),
    }
    envelope = sign_delegation(payload, root_key)
    declared = invocation["declared"]
    try:
        verify_delegation_chain(
            [envelope],
            trusted_root_keys={"root-key": _jwk(root_key, "root-key")},
            expected_root_issuer=mandate["principal"],
            expected_audience=AUDIENCE,
            required_action=declared["action"],
            required_resource=declared["resource"],
            now=datetime.fromisoformat(invocation["t"]),
        )
    except DelegationChainError as exc:
        return {"adae": "reject", "reason": str(exc)}
    if invocation.get("actor") != mandate.get("subject_agent"):
        return {"adae": "reject", "reason": "adapter check: invocation actor is not the mandate's subject agent"}
    return {
        "adae": "accept",
        "reason": "mapped grant covers the invoked action and resource at the invocation time",
        "invocation_seconds_after_nbf": _epoch(invocation["t"]) - _epoch(claims["nbf"]),
    }


def _records(packet: dict) -> list[str]:
    found = [
        f"call_statement {statement.get('id')} {statement.get('disposition')}"
        for statement in packet.get("call_statements", [])
    ]
    found += [f"effect {effect.get('id')}" for effect in packet.get("effects", [])]
    return found


def main(amep_dir: str, amep_sha: str, out_json: str) -> None:
    root = Path(amep_dir)
    expected = {case["id"]: case for case in json.loads((root / "expected.json").read_text())["cases"]}
    rows = []
    for path in sorted((root / "packets").glob("*.json")):
        data = path.read_bytes()
        packet = json.loads(data)
        case_id = path.stem
        rows.append(
            {
                "case_id": case_id,
                "packet_sha256": hashlib.sha256(data).hexdigest(),
                "amep_expected": expected[case_id]["amep"],
                "pattern4_expected": expected[case_id]["pattern4"],
                "adae_authorization": _authorization(packet),
                "adae_completion": {"adae": "no claim", "reason": NO_CLAIM, "records_present": _records(packet)},
            }
        )
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    result = {
        "suite": "cosai-ws4-pattern4",
        "amep_source": f"stafordtituss/amep@{amep_sha} interop/cosai-ws4-pattern4/",
        "adae_verifier_commit": commit,
        "verifier": "ada_ledger.delegation.verify_delegation_chain",
        "status": "alpha; one author run; not independently reviewed",
        "amep_signatures_checked_by_adae": False,
        "cases": rows,
    }
    Path(out_json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:4])
