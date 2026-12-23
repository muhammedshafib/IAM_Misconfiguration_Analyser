from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth.service import get_current_user
from app.database.connection import get_db
from app.models.auth import User

from app.repositories.scan_repository import (
    get_findings,
    update_finding_status,
)

from app.schemas.database import FindingStatusUpdate


router = APIRouter(
    prefix="/api/findings",
    tags=["Findings"],
)


ALLOWED_STATUSES = {
    "open",
    "acknowledged",
    "resolved",
    "false_positive",
}


@router.get("")
def list_findings(

    scan_id: str | None = None,

    severity: str | None = None,

    status: str | None = None,

    resource_type: str | None = None,

    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),

):

    findings = get_findings(

        db=db,

        owner_id=user.id,

        scan_id=scan_id,

        severity=severity,

        status=status,

        resource_type=resource_type,

    )

    return [

        {

            "finding_id": item.finding_id,

            "scan_id": item.scan_id,

            "check_id": item.check_id,

            "title": item.title,

            "resource_name": item.resource_name,

            "resource_type": item.resource_type,

            "resource_arn": item.resource_arn,

            "severity": item.severity,

            "status": item.status,

            "risk_points": item.risk_points,

            "description": item.description,

            "evidence": item.evidence,

            "recommendation": item.recommendation,

            "created_at": item.created_at,

            "updated_at": item.updated_at,

        }

        for item in findings

    ]


@router.patch("/{finding_id}/status")
def change_finding_status(

    finding_id: str,

    request: FindingStatusUpdate,

    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),

):

    new_status = request.status.lower()

    if new_status not in ALLOWED_STATUSES:

        raise HTTPException(
            status_code=400,
            detail="Invalid finding status.",
        )

    finding = update_finding_status(

        db=db,

        finding_id=finding_id,

        new_status=new_status,

        owner_id=user.id,

    )

    if not finding:

        raise HTTPException(
            status_code=404,
            detail="Finding not found.",
        )

    return {

        "message": "Finding status updated successfully.",

        "finding_id": finding.finding_id,

        "scan_id": finding.scan_id,

        "status": finding.status,

        "updated_at": finding.updated_at,

    }