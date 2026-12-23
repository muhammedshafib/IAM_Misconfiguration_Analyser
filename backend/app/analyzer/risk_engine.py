from app.utils.severity import (
    normalize_severity,
    severity_points,
)


def calculate_finding_risk(finding: dict) -> dict:
    """
    Calculate the risk points for one finding.
    """

    severity = normalize_severity(
        finding.get("severity", "informational")
    )

    points = severity_points(severity)

    return {
        **finding,
        "severity": severity,
        "risk_points": points,
    }


def calculate_account_risk(findings: list[dict]) -> dict:
    """
    Calculate an account-level risk score.

    Maximum score is 100.
    Higher score means greater identified risk.
    """

    total_points = 0

    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }

    scored_findings = []

    for finding in findings:
        scored = calculate_finding_risk(finding)

        severity = scored["severity"]

        severity_counts[severity] += 1
        total_points += scored["risk_points"]

        scored_findings.append(scored)

    risk_score = min(total_points, 100)
    security_posture_score = 100 - risk_score

    if risk_score >= 75:
        risk_level = "critical"
    elif risk_score >= 50:
        risk_level = "high"
    elif risk_score >= 25:
        risk_level = "medium"
    elif risk_score > 0:
        risk_level = "low"
    else:
        risk_level = "minimal"

    return {
        "risk_score": risk_score,
        "security_posture_score": security_posture_score,
        "risk_level": risk_level,
        "total_findings": len(scored_findings),
        "severity_counts": severity_counts,
        "total_risk_points": total_points,
        "findings": scored_findings,
    }
    
def evaluate_scan(scan_data: dict) -> dict:
    """
    Complete analysis and risk evaluation pipeline.
    """

    from app.analyzer.analyzer_engine import analyze_scan_data
    from app.analyzer.finding_manager import prioritize_findings

    # Step 1: Run Part 4 detection engine
    analysis_result = analyze_scan_data(scan_data)

    # Step 2: Calculate risk scores
    risk_result = calculate_account_risk(
        analysis_result["findings"]
    )

    # Step 3: Prioritize findings
    prioritized = prioritize_findings(
        risk_result["findings"]
    )

    # Step 4: Build final result
    return {
        "scan_metadata": analysis_result.get(
            "scan_metadata", {}
        ),
        "summary": analysis_result.get("summary", {}),
        "risk_summary": {
            "risk_score": risk_result["risk_score"],
            "security_posture_score": (
                risk_result["security_posture_score"]
            ),
            "risk_level": risk_result["risk_level"],
            "total_findings": risk_result["total_findings"],
            "severity_counts": risk_result["severity_counts"],
            "total_risk_points": risk_result["total_risk_points"],
        },
        "finding_status_summary": {
            "total": len(prioritized),
            "open": sum(
                1 for item in prioritized
                if item.get("status", "open") == "open"
            ),
            "in_progress": 0,
            "resolved": 0,
            "accepted_risk": 0,
        },
        "findings": prioritized,
    }