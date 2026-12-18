"""Verify the v4 lab receipt and delegated scope at the signed receipt time."""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from ada_ledger.delegation import delegation_digest, verify_delegation_chain
from ada_ledger.evidence import verify_execution_evidence_bundle
from ada_ledger.receipts import verify_receipt


def verify(directory, policy):
    def load(name):
        return json.loads((directory / name).read_text())

    evidence = load("evidence.json")
    chain = load("delegation.json")
    verify_record(evidence, load("signed-receipt.json")["jws"], chain, policy)


def verify_record(evidence, jws, chain, policy):
    verify_execution_evidence_bundle(evidence)
    signed = verify_receipt(jws, policy["receipt_key"])
    context = evidence["receipt_context"]
    action = context["action_record_json"]
    root = policy["root_key"]
    verify_delegation_chain(
        chain,
        trusted_root_keys={root["kid"]: root},
        expected_root_issuer=policy["root_issuer"],
        expected_audience=policy["audience"],
        required_action=policy["action"],
        required_resource=policy["resource"],
        now=datetime.fromtimestamp(signed["issued_at"], UTC),
    )
    terminal = chain[-1]["payload"]
    digests = [delegation_digest(hop) for hop in chain]
    amount = action["amount_minor"]
    if not (
        signed["tenant_id"]
        == evidence["tenant_id"]
        == context["tenant_id"]
        == policy["tenant_id"]
        and signed["delegation_digests"] == context["delegation_digests"] == digests
        and signed["action_jti"] == evidence["action_jti"] == context["action_jti"]
        and signed["action_digest"] == context["action_digest"]
        and signed["verification_digest"] == context["verification_digest"]
        and signed["delegatee"]
        == action["agent_id"]
        == action["principal_subject"]
        == terminal["delegatee"]
        == policy["subject"]
        and all(
            action[key] == policy[key] for key in ("action", "resource", "audience")
        )
        and type(amount) is int
        and 0 <= amount <= terminal["max_spend_minor"]
        and action["currency"] == terminal["currency"]
    ):
        raise ValueError(
            "receipt, signed delegation and policy do not describe the same action"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    args = parser.parse_args()
    verify(args.directory, json.loads(args.policy.read_text()))
    print("Signed delegation and receipt verified against the supplied lab policy.")
