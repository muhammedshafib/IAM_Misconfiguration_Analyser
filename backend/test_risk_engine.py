from app.analyzer.risk_engine import (
    calculate_account_risk,
    evaluate_scan,
)
from app.analyzer.finding_manager import (
    prioritize_findings,
    filter_findings,
    update_finding_status,
    build_finding_summary,
)


sample_findings = [
    {
        "finding_id": "F-001",
        "check_id": "wildcard_permissions",
        "title": "Wildcard permissions detected",
        "severity": "critical",
        "resource_type": "user",
        "resource_name": "admin-user",
        "status": "open",
    },
    {
        "finding_id": "F-002",
        "check_id": "missing_mfa",
        "title": "MFA is not enabled",
        "severity": "high",
        "resource_type": "user",
        "resource_name": "developer-user",
        "status": "open",
    },
    {
        "finding_id": "F-003",
        "check_id": "old_access_key",
        "title": "Old access key",
        "severity": "medium",
        "resource_type": "access_key",
        "resource_name": "developer-user",
        "status": "open",
    },
    {
        "finding_id": "F-004",
        "check_id": "inline_policy_review",
        "title": "Inline policy review",
        "severity": "informational",
        "resource_type": "role",
        "resource_name": "application-role",
        "status": "open",
    },
]


def test_risk_scoring():
    result = calculate_account_risk(sample_findings)

    assert result["risk_score"] == 49
    assert result["security_posture_score"] == 51
    assert result["total_findings"] == 4

    print("Risk scoring test passed.")


def test_prioritization():
    result = prioritize_findings(sample_findings)

    assert result[0]["severity"] == "critical"
    assert result[-1]["severity"] == "informational"

    print("Finding prioritization test passed.")


def test_filtering():
    result = filter_findings(
        sample_findings,
        severity="high",
    )

    assert len(result) == 1
    assert result[0]["finding_id"] == "F-002"

    print("Finding filtering test passed.")


def test_status_update():
    findings = [dict(item) for item in sample_findings]

    update_finding_status(
        findings,
        "F-002",
        "in_progress",
    )

    assert findings[1]["status"] == "in_progress"

    print("Finding status update test passed.")


def test_finding_summary():
    findings = [dict(item) for item in sample_findings]

    update_finding_status(findings, "F-001", "resolved")
    update_finding_status(findings, "F-002", "in_progress")

    summary = build_finding_summary(findings)

    assert summary["total"] == 4
    assert summary["resolved"] == 1
    assert summary["in_progress"] == 1
    assert summary["open"] == 2

    print("Finding summary test passed.")


if __name__ == "__main__":
    test_risk_scoring()
    test_prioritization()
    test_filtering()
    test_status_update()
    test_finding_summary()

    print("\nAll Part 5 tests passed.")