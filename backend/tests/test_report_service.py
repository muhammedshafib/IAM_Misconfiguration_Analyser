
from datetime import datetime, timezone
from types import SimpleNamespace

from app.services.report_service import (
    generate_csv_report,
    generate_json_report,
    generate_html_report,
    safe_csv_value,
)


def sample_scan():
    return SimpleNamespace(
        scan_id="test-scan-001",
        profile_name="account-123456789012",
        status="completed",
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        summary={"users": 2},
        risk_summary={
            "risk_score": 45,
            "risk_level": "medium",
            "total_findings": 1,
        },
        result_data={
            "summary": {"users": 2},
            "risk_summary": {
                "risk_score": 45,
                "risk_level": "medium",
                "total_findings": 1,
            },
            "findings": [
                {
                    "finding_id": "finding-001",
                    "check_id": "wildcard_policy",
                    "title": "Wildcard permission detected",
                    "resource_name": "test-user",
                    "resource_type": "IAM User",
                    "resource_arn": "arn:aws:iam::123456789012:user/test-user",
                    "severity": "high",
                    "status": "open",
                    "risk_points": 25,
                    "description": "A wildcard action was detected.",
                    "evidence": {"action": "*"},
                    "recommendation": "Restrict the policy actions.",
                }
            ],
        },
    )


def test_json_report_contains_scan_information():
    content = generate_json_report(sample_scan())

    assert "test-scan-001" in content
    assert "wildcard_policy" in content
    assert "test-user" in content


def test_csv_report_contains_finding_columns():
    content = generate_csv_report(sample_scan())

    assert "Finding Title" in content
    assert "Wildcard permission detected" in content
    assert "test-user" in content


def test_html_report_escapes_untrusted_text():
    scan = sample_scan()
    scan.result_data["findings"][0]["title"] = "<script>alert(1)</script>"

    content = generate_html_report(scan)

    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;" in content


def test_csv_formula_prefix_is_neutralized():
    assert safe_csv_value("=1+1").startswith("'")
    assert safe_csv_value("@SUM(A1:A2)").startswith("'")
