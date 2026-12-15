import json
from pathlib import Path


def test_audit_summary_has_versioned_findings_and_explicit_limitations() -> None:
    summary = json.loads((Path(__file__).resolve().parents[1] / 'docs/security/audit-summary.json').read_text())
    assert summary['schema_version'] == '1.0'
    assert summary['repository'] == 'danielcarredano/ADAE'
    assert 'not an independent third-party audit' in summary['review_type']
    assert summary['branch'] == 'milestone/audit-hardening-v1'
    assert summary['commit']
    assert summary['findings']
    assert summary['limitations']
    ids = [finding['id'] for finding in summary['findings']]
    assert len(ids) == len(set(ids))
    for finding in summary['findings']:
        assert {'id', 'severity', 'status', 'component', 'evidence', 'remediation', 'residual_risk'} <= finding.keys()
        assert finding['severity'] in {'critical', 'high', 'medium', 'low', 'info'}
