from app.utils.severity import (
    normalize_severity,
    severity_rank,
)


VALID_STATUSES = {
    "open",
    "in_progress",
    "resolved",
    "accepted_risk",
}


def prioritize_findings(findings: list[dict]) -> list[dict]:
    """
    Return findings from highest to lowest severity.
    """

    return sorted(
        findings,
        key=lambda finding: (
            severity_rank(finding.get("severity", "low")),
            finding.get("risk_points", 0),
        ),
        reverse=True,
    )


def filter_findings(
    findings: list[dict],
    severity: str | None = None,
    status: str | None = None,
    resource_type: str | None = None,
) -> list[dict]:

    filtered = findings

    if severity:
        requested_severity = normalize_severity(severity)

        filtered = [
            finding
            for finding in filtered
            if normalize_severity(
                finding.get("severity", "informational")
            ) == requested_severity
        ]

    if status:
        requested_status = status.lower().strip()

        filtered = [
            finding
            for finding in filtered
            if finding.get("status", "open").lower()
            == requested_status
        ]

    if resource_type:
        requested_type = resource_type.lower().strip()

        filtered = [
            finding
            for finding in filtered
            if finding.get("resource_type", "").lower()
            == requested_type
        ]

    return filtered


def update_finding_status(
    findings: list[dict],
    finding_id: str,
    new_status: str,
) -> list[dict]:

    new_status = new_status.lower().strip()

    if new_status not in VALID_STATUSES:
        raise ValueError(
            f"Invalid status: {new_status}"
        )

    updated = False

    for finding in findings:
        if finding.get("finding_id") == finding_id:
            finding["status"] = new_status
            updated = True
            break

    if not updated:
        raise ValueError(
            f"Finding not found: {finding_id}"
        )

    return findings


def build_finding_summary(findings: list[dict]) -> dict:
    summary = {
        "total": len(findings),
        "open": 0,
        "in_progress": 0,
        "resolved": 0,
        "accepted_risk": 0,
    }

    for finding in findings:
        status = finding.get("status", "open").lower()

        if status in summary:
            summary[status] += 1

    return summary