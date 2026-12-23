from copy import deepcopy
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.scan import Scan
from app.models.finding import Finding


def save_scan(
    db: Session,
    profile_name: str | None,
    result: dict,
    owner_id: int,
):
    """
    Save one completed scan and its findings.
    """

    try:

        scan_id = str(uuid4())

        # Work on a copy so the caller's data is not changed
        result = deepcopy(result)

        findings_data = result.get("findings") or []

        # Store the same ID and status in the JSON result
        # and in the findings table
        for item in findings_data:

            item["finding_id"] = str(
                item.get("finding_id") or uuid4()
            )

            item["status"] = item.get("status") or "open"

        risk_summary = result.get("risk_summary") or {}

        summary = result.get("summary") or {}

        # Create scan record
        scan = Scan(

            scan_id=scan_id,

            owner_id=owner_id,

            profile_name=(
                profile_name or "direct-credentials"
            ),

            status="completed",

            started_at=datetime.now(timezone.utc),

            completed_at=datetime.now(timezone.utc),

            total_findings=len(findings_data),

            risk_score=risk_summary.get(
                "risk_score",
                0,
            ),

            risk_level=risk_summary.get(
                "risk_level",
            ),

            summary=summary,

            risk_summary=risk_summary,

            result_data=result,
        )

        db.add(scan)

        db.flush()

        # Save each finding
        for item in findings_data:

            finding = Finding(

                finding_id=item["finding_id"],

                scan_id=scan_id,

                check_id=item.get("check_id"),

                title=item.get(
                    "title",
                    "Untitled finding",
                ),

                resource_name=item.get(
                    "resource_name"
                ),

                resource_type=item.get(
                    "resource_type"
                ),

                resource_arn=item.get(
                    "resource_arn"
                ),

                severity=item.get(
                    "severity",
                    "unknown",
                ),

                status=item["status"],

                risk_points=item.get(
                    "risk_points",
                    0,
                ),

                description=item.get(
                    "description"
                ),

                evidence=item.get(
                    "evidence"
                ),

                recommendation=item.get(
                    "recommendation"
                ),
            )

            db.add(finding)

        # Save all records together
        db.commit()

        db.refresh(scan)

        return scan

    except Exception:

        db.rollback()

        raise


def get_scan_by_id(
    db: Session,
    scan_id: str,
    owner_id: int,
):

    return (
        db.query(Scan)
        .filter(Scan.scan_id == scan_id, Scan.owner_id == owner_id)
        .first()
    )


def get_latest_scan(db: Session, owner_id: int):

    return (
        db.query(Scan)
        .filter(Scan.owner_id == owner_id)
        .order_by(Scan.started_at.desc())
        .first()
    )


def get_scan_history(
    db: Session,
    owner_id: int,
    limit: int = 50,
):

    return (
        db.query(Scan)
        .filter(Scan.owner_id == owner_id)
        .order_by(Scan.started_at.desc())
        .limit(limit)
        .all()
    )


def get_findings(
    db: Session,
    owner_id: int,
    scan_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    resource_type: str | None = None,
):

    query = db.query(Finding).join(Scan).filter(Scan.owner_id == owner_id)

    if scan_id:

        query = query.filter(
            Finding.scan_id == scan_id
        )

    if severity:

        query = query.filter(
            Finding.severity.ilike(severity)
        )

    if status:

        query = query.filter(
            Finding.status.ilike(status)
        )

    if resource_type:

        query = query.filter(
            Finding.resource_type.ilike(resource_type)
        )

    return (
        query
        .order_by(Finding.created_at.desc())
        .all()
    )


def update_finding_status(
    db: Session,
    finding_id: str,
    new_status: str,
    owner_id: int,
):

    finding = (
        db.query(Finding)
        .join(Scan)
        .filter(Finding.finding_id == finding_id, Scan.owner_id == owner_id)
        .order_by(Finding.created_at.desc())
        .first()
    )

    if not finding:

        return None

    finding.status = new_status

    finding.updated_at = datetime.now(timezone.utc)

    # Also update the saved JSON result, otherwise the old
    # status comes back when the scan is loaded again
    scan = get_scan_by_id(db, finding.scan_id, owner_id)

    if scan and scan.result_data:

        result = deepcopy(scan.result_data)

        for item in result.get("findings") or []:

            if item.get("finding_id") == finding_id:

                item["status"] = new_status

        # Assign a new object so SQLAlchemy detects the change
        scan.result_data = result

    db.commit()

    db.refresh(finding)

    return finding