from __future__ import annotations

from datetime import datetime

import pytest

from ada_ledger.delegation import (
    REASON_CODE_CATEGORIES,
    DelegationChainError,
    delegation_digest,
    sign_delegation,
    verify_delegation_chain,
)
from ada_ledger.delegation_diagnose import (
    ATTENUATION,
    REQUEST,
    STRUCTURE,
    DelegationFinding,
    diagnose_delegation_chain,
)
from adae_conformance.delegation_chain_v1 import build_delegation_chain_probes
from conformance.keys import fixed_signer
from tests.test_delegation import NOW, fixture_chain, verify

PARAMS = {"expected_root_issuer": "org:acme", "expected_audience": "payments-api",
              "required_resource": "account:123", "now": NOW}
PRINCIPALS = ["org:acme", "agent:a", "agent:b", "agent:c", "agent:d"]
SIGNERS = {p: fixed_signer(p, p + "-key") for p in PRINCIPALS}
NBF = int(NOW.timestamp()) - 3600
LATE = int(NOW.timestamp()) + 8 * 3600
EARLY = int(NOW.timestamp()) - 60


def build(grants):
    """grants: list of (actions, expires_at, max_spend_minor), root first."""
    out = []
    for i, (actions, exp, spend) in enumerate(grants):
        payload = {
            "version": "adae-delegation/1", "id": f"node-{i}", "root_id": "root-1",
            "parent_digest": delegation_digest(out[-1]) if out else None, "hop": i,
            "issuer": PRINCIPALS[i], "issuer_key_id": SIGNERS[PRINCIPALS[i]].kid,
            "delegatee": PRINCIPALS[i + 1], "audience": ["payments-api"],
            "actions": list(actions), "resources": ["account:123"],
            "not_before": NBF, "expires_at": exp, "max_hops": 8 - i, "max_calls": 10,
            "max_spend_minor": spend, "currency": "USD",
            "delegatee_signing_key": SIGNERS[PRINCIPALS[i + 1]].public_jwk(),
        }
        out.append(sign_delegation(payload, SIGNERS[PRINCIPALS[i]]._private))
    return out


def roots():
    return {SIGNERS["org:acme"].kid: SIGNERS["org:acme"].public_jwk()}


def both(chain, action):
    diagnosis = diagnose_delegation_chain(chain, trusted_root_keys=roots(), required_action=action, **PARAMS)
    try:
        verify_delegation_chain(chain, trusted_root_keys=roots(), required_action=action, **PARAMS)
        verified = True
    except DelegationChainError:
        verified = False
    assert diagnosis.ok is verified
    return diagnosis


BOTH = ["payment:create", "payment:read"]
READ = ["payment:read"]


def test_valid_chain_has_no_findings():
    chain, root = fixture_chain()
    diagnosis = diagnose_delegation_chain(chain, trusted_root_keys={"root-key": root},
                                          required_action="payment:read", **PARAMS)
    assert diagnosis.ok and diagnosis.hops_read == 3
    assert verify(chain, root)


def test_reacquired_action_reports_the_widening_and_the_request_gap():
    # Hop 2 takes back create after hop 1 gave it up, and the request is create.
    # verify_delegation_chain stops at hop 1 on the request check and never names the widening.
    chain = build([(BOTH, LATE, 100), (READ, LATE, 100), (BOTH, LATE, 100), (BOTH, LATE, 100)])
    with pytest.raises(DelegationChainError, match="does not authorize"):
        verify_delegation_chain(chain, trusted_root_keys=roots(), required_action="payment:create", **PARAMS)
    d = both(chain, "payment:create")
    assert [(f.hop, f.code) for f in d.of_kind(REQUEST)] == [(1, "action_not_authorized")]
    assert [(f.hop, f.code, f.issuer) for f in d.of_kind(ATTENUATION)] == [(2, "actions_widened", "agent:b")]


def test_reacquired_action_with_request_inside_every_grant():
    # Same chain, request is read: only the widening remains. The chain is still refused.
    chain = build([(BOTH, LATE, 100), (READ, LATE, 100), (BOTH, LATE, 100), (BOTH, LATE, 100)])
    d = both(chain, "payment:read")
    assert d.of_kind(REQUEST) == ()
    assert [(f.hop, f.code, f.issuer) for f in d.findings] == [(2, "actions_widened", "agent:b")]


def test_extended_validity_reports_both_findings():
    chain = build([(BOTH, LATE, 100), (BOTH, EARLY, 100), (BOTH, LATE, 100)])
    d = both(chain, "payment:read")
    assert [(f.hop, f.code) for f in d.of_kind(REQUEST)] == [(1, "expired")]
    assert [(f.hop, f.code, f.issuer) for f in d.of_kind(ATTENUATION)] == [(2, "validity_widened", "agent:b")]


def test_spend_widening_is_attenuation_only():
    chain = build([(BOTH, LATE, 100), (BOTH, LATE, 20), (BOTH, LATE, 60)])
    d = both(chain, "payment:read")
    assert [(f.hop, f.kind, f.code) for f in d.findings] == [(2, ATTENUATION, "spend_ceiling_widened")]


def test_request_outside_a_valid_narrowing_is_request_only():
    chain = build([(BOTH, LATE, 100), (READ, LATE, 100), (READ, LATE, 100)])
    d = both(chain, "payment:create")
    assert d.of_kind(ATTENUATION) == ()
    assert [(f.hop, f.code) for f in d.findings] == [(1, "action_not_authorized"), (2, "action_not_authorized")]


def test_structural_failure_stops_the_walk():
    chain = build([(BOTH, LATE, 100), (READ, LATE, 100), (BOTH, LATE, 100)])
    chain[1] = {"payload": dict(chain[1]["payload"], max_calls=9), "signature": chain[1]["signature"]}
    d = both(chain, "payment:create")
    assert d.findings[-1].kind == STRUCTURE and d.findings[-1].hop == 1
    assert d.hops_read == 1
    assert all(f.hop == 1 for f in d.findings if f.kind == STRUCTURE)


def test_ok_matches_verifier_on_every_delegation_conformance_probe():
    probes = build_delegation_chain_probes()
    assert len(probes) == 29
    for probe in probes:
        values = probe.request["input"]
        kwargs = {
            "trusted_root_keys": values["trusted_root_keys"],
            "expected_root_issuer": values["expected_root_issuer"],
            "expected_audience": values["expected_audience"],
            "required_action": values["required_action"],
            "required_resource": values["required_resource"],
            "now": datetime.fromisoformat(values["now"]),
            "max_chain_length": values["max_chain_length"],
        }
        try:
            verify_delegation_chain(values["chain"], **kwargs)
            verified = True
        except (DelegationChainError, KeyError, OverflowError, TypeError, ValueError):
            verified = False
        try:
            ok = diagnose_delegation_chain(values["chain"], **kwargs).ok
        except (KeyError, OverflowError, TypeError, ValueError):
            ok = False
        assert ok is verified, probe.case_id


def test_finding_codes_come_only_from_the_verifier_registry():
    with pytest.raises(ValueError, match="unregistered delegation reason code"):
        DelegationFinding(0, STRUCTURE, "structure_invalid", "not a registered code")
    finding = DelegationFinding(1, ATTENUATION, "actions_widened", "child actions escalate parent authority")
    assert finding.category == REASON_CODE_CATEGORIES["actions_widened"] == "attenuation_violation"


def test_diagnosis_names_the_verifier_reason_code_on_every_delegation_conformance_probe():
    for probe in build_delegation_chain_probes():
        values = probe.request["input"]
        kwargs = {
            "trusted_root_keys": values["trusted_root_keys"],
            "expected_root_issuer": values["expected_root_issuer"],
            "expected_audience": values["expected_audience"],
            "required_action": values["required_action"],
            "required_resource": values["required_resource"],
            "now": datetime.fromisoformat(values["now"]),
            "max_chain_length": values["max_chain_length"],
        }
        diagnosis = diagnose_delegation_chain(values["chain"], **kwargs)
        assert all(f.code in REASON_CODE_CATEGORIES for f in diagnosis.findings), probe.case_id
        try:
            verify_delegation_chain(values["chain"], **kwargs)
        except DelegationChainError as exc:
            assert exc.code in {f.code for f in diagnosis.findings}, probe.case_id
        else:
            assert diagnosis.ok, probe.case_id
