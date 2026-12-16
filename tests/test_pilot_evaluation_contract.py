from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PILOT = ROOT / "docs" / "pilot" / "controlled-staging-evaluation.md"
EVALUATION = ROOT / "docs" / "security-engineer-evaluation.md"


def test_paid_pilot_protocol_has_explicit_entry_gates_and_customer_control() -> None:
    text = PILOT.read_text(encoding="utf-8")
    required = (
        "PR #35",
        "genuinely independent human reviewer",
        "versioned release artifact",
        "customer-approved",
        "integration library, not a managed production service",
        "customer owns and provisions its environment",
        "No production side effects",
    )
    for phrase in required:
        assert phrase in text


def test_paid_pilot_protocol_defines_complete_acceptance_matrix() -> None:
    text = PILOT.read_text(encoding="utf-8")
    for number in range(1, 13):
        assert f"| A{number} |" in text
    for phrase in (
        "OIDC validation",
        "Workload identity",
        "Cross-layer binding",
        "Delegation attenuation",
        "Replay and concurrency",
        "Durable revocation",
        "Evidence integrity",
        "Adapter safety",
        "Failure behavior",
        "Tenant isolation",
        "Operations",
    ):
        assert phrase in text


def test_pilot_protocol_separates_crl_and_pqc_claims_from_verified_scope() -> None:
    text = PILOT.read_text(encoding="utf-8")
    assert "published zero CRLs" in text
    assert "does **not** prove native SPIRE Workload API CRL publication" in text
    assert "PQC is not part of the initial production acceptance claim" in text
    assert "CNSA 2.0 compliance" in text
    assert "FIPS validation" in text


def test_pilot_protocol_contains_stop_conditions_and_closeout_verdicts() -> None:
    text = PILOT.read_text(encoding="utf-8")
    assert "## 7. Stop conditions and rollback" in text
    assert "## 8. Deliverables and final decision" in text
    assert "Accepted for continued non-production integration" in text
    assert "Conditionally accepted" in text
    assert "Not accepted" in text
    assert "A staging acceptance is not production authorization." in text


def test_security_engineer_guide_links_to_pilot_protocol() -> None:
    text = EVALUATION.read_text(encoding="utf-8")
    assert "pilot/controlled-staging-evaluation.md" in text



def test_customer_acceptance_record_captures_scope_verdicts_and_signoff_without_secrets() -> None:
    record = (ROOT / "docs" / "pilot" / "customer-staging-acceptance-record.md").read_text(
        encoding="utf-8"
    )
    for number in range(1, 13):
        assert f"| A{number} |" in record
    for phrase in (
        "Do not enter secrets here.",
        "Entry-gate checklist",
        "Separate CRL and PQC records",
        "Stop / rollback record",
        "Closeout decision",
        "Customer security approver",
        "A staging acceptance is not production authorization.",
    ):
        assert phrase in record


def test_controlled_pilot_protocol_links_to_customer_acceptance_record() -> None:
    text = PILOT.read_text(encoding="utf-8")
    assert "customer-staging-acceptance-record.md" in text
