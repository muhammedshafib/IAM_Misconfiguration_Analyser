
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.auth.service import get_current_user
from app.database.connection import get_db
from app.models.auth import User
from app.repositories.scan_repository import (
    get_scan_by_id,
    get_latest_scan,
)

from app.services.report_service import (
    generate_csv_report,
    generate_json_report,
    generate_html_report,
)


router = APIRouter(
    prefix="/api/reports",
    tags=["Reports"],
)


@router.get("/{scan_id}")
def download_report(
    scan_id: str,
    format: str = "json",
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scan = (
        get_latest_scan(db, user.id)
        if scan_id == "latest"
        else get_scan_by_id(db, scan_id, user.id)
    )

    if not scan:
        raise HTTPException(
            status_code=404,
            detail="Scan not found. Run an IAM scan first.",
        )

    report_format = format.lower()

    if report_format == "json":
        content = generate_json_report(scan)
        media_type = "application/json"

    elif report_format == "csv":
        content = generate_csv_report(scan)
        media_type = "text/csv; charset=utf-8"

    elif report_format == "html":
        content = generate_html_report(scan)
        media_type = "text/html; charset=utf-8"

    else:
        raise HTTPException(
            status_code=400,
            detail="Unsupported format. Use csv, json, or html.",
        )

    filename = f"iam-security-report-{scan.scan_id}.{report_format}"

    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
