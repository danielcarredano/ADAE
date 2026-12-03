from dataclasses import replace
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_enterprise_authorization import (
    EXECUTOR_ID,
    NOW,
    TENANT,
    FakeLedger,
    action_request,
    executor_svid,
    jwk,
    make_backend,
    make_chain,
)

from ada_ledger.attestation import HopAcceptance, Peer
from ada_ledger.delegation import delegation_digest
from ada_ledger.responsibility import sign_responsibility_record


class Material:
    def __init__(self, chain):
        self.records = {}
        private = {}
        for e in chain:
            hop = e["payload"]
            digest = delegation_digest(e)
            for name in (hop["issuer"], hop["delegatee"]):
                private.setdefault(name, Ed25519PrivateKey.generate())
            statement = {
                "profile": "adae-responsibility-statement/1",
                "record_id": hop["id"],
                "tenant_id": TENANT,
                "delegation_digest": digest,
                "delegator_principal": hop["issuer"],
                "delegatee_principal": hop["delegatee"],
                "authority_basis_digest": "sha256:" + "1" * 64,
                "terms_digest": "sha256:" + "2" * 64,
                "terms_version": "1",
                "permitted_actions": ["payment:read"],
                "prohibited_actions": ["payment:delete"],
                "resources": ["account:123"],
                "obligations": ["retain receipt"],
                "valid_from": int(NOW.timestamp()) - 1,
                "valid_until": int((NOW + timedelta(minutes=2)).timestamp()),
            }
            record = sign_responsibility_record(
                statement,
                delegator_private_key=private[hop["issuer"]],
                delegator_key_id="key",
                delegatee_private_key=private[hop["delegatee"]],
                delegatee_key_id="key",
                accepted_at=NOW,
            )
            self.records[digest] = HopAcceptance(
                record,
                {k: {"key": jwk(v, "key")} for k, v in private.items()},
                statement["authority_basis_digest"],
                statement["terms_digest"],
                "1",
            )
        self.live = Peer(
            EXECUTOR_ID,
            "connection",
            replace(executor_svid(), issuer_digest="3" * 64),
            "adae-mcp-executor",
            {EXECUTOR_ID: ["agent:c"]},
            "relay",
            "1",
            ("4" * 64,),
        )

    async def peer(self, principal):
        return self.live

    async def acceptance(self, tenant_id, delegation_digest):
        assert tenant_id == TENANT
        return self.records[delegation_digest]


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["valid", "peer", "terms", "revoked_workload"])
async def test_attested_authorization(case):
    chain, root = make_chain()
    host = Material(chain)
    ledger = FakeLedger(root)
    backend = make_backend(ledger)
    backend.attestation = host
    backend.executor_svid = replace(backend.executor_svid, issuer_digest="5" * 64)
    if case == "peer":
        host.live = replace(host.live, connection_id="")
    elif case == "terms":
        first = delegation_digest(chain[0])
        host.records[first] = replace(host.records[first], terms_version="2")
    elif case == "revoked_workload":
        ledger.revoked.add("4" * 64)
    decision = await backend.authorize_action(action_request(chain))
    assert decision.allowed == (case == "valid")
    if decision.allowed:
        action = ledger.consume_calls[0]["action"]
        assert action["attestation"]["chain"] == list(chain)
        assert len(action["attestation"]["responsibilities"]) == len(chain)
        assert action["expires_at"] == int((NOW + timedelta(minutes=2)).timestamp())
        assert action["revocation_checkpoint"]["epoch"] == ledger.current_epoch
    else:
        assert not ledger.consume_calls


@pytest.mark.asyncio
async def test_offline_responsibility_verification_uses_independent_terms_policy():
    from ada_ledger.evidence import (
        EvidenceVerificationError,
        verify_historical_attestation,
    )
    from ada_ledger.responsibility import ResponsibilityBindingError

    chain, root = make_chain()
    host = Material(chain)
    ledger = FakeLedger(root)
    backend = make_backend(ledger)
    backend.executor_svid = replace(backend.executor_svid, issuer_digest="5" * 64)
    backend.attestation = host
    assert (await backend.authorize_action(action_request(chain))).allowed
    action = ledger.consume_calls[0]["action"]
    bundle = {
        "profile": "adae-execution-evidence/1",
        "tenant_id": TENANT,
        "receipt_context": {
            "action_record_json": action,
            "delegation_digests": list(host.records),
        },
    }
    policy = {
        "tenant_id": TENANT,
        "trusted_roots": {"org:acme": {"root-key": root}},
        "trusted_principal_keys": host.records[
            delegation_digest(chain[-1])
        ].principal_keys,
        "relay_policy": host.live.relay_policy,
        "relay_policy_version": "1",
        "relay_policy_id": "relay",
        "svid_audience": host.live.audience,
        "hop_terms": {
            d: {
                "terms_digest": item.terms_digest,
                "terms_version": item.terms_version,
                "authority_basis_digest": item.authority_basis_digest,
            }
            for d, item in host.records.items()
        },
    }
    verify_historical_attestation(bundle, policy)
    peer = action["attestation"]["binding"]["transport_peer_spiffe_id"]
    with pytest.raises(EvidenceVerificationError, match="invalid_historical_relay"):
        verify_historical_attestation(bundle, {**policy, "relay_policy": {peer: action["principal_subject"]}})
    policy["hop_terms"][delegation_digest(chain[0])]["terms_version"] = "2"
    with pytest.raises(ResponsibilityBindingError):
        verify_historical_attestation(bundle, policy)
