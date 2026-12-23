import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth.service import get_current_user
from app.database.connection import get_db
from app.models.auth import User
from app.schemas.scan import ScanRequest

from app.collector.iam_collector import IAMCollector
from app.collector.aws_connection import (
    AWSConnection,
    AWSConnectionError,
)

from app.analyzer.risk_engine import evaluate_scan
from app.analyzer.attack_path_analyzer import find_attack_paths
from app.analyzer.exploit_validator import validate_attack_path

from app.repositories.scan_repository import (
    save_scan,
    get_scan_by_id,
    get_latest_scan,
    get_scan_history,
)


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/scan",
    tags=["Scan"],
)


def format_scan(scan):
    if not scan:
        return None

    return {
        "scan_id": scan.scan_id,
        "status": scan.status,
        "timestamp": scan.completed_at or scan.started_at,
        "profile_name": scan.profile_name,
        "result": scan.result_data or {},
    }


@router.post("/start")
def start_scan(
    request: ScanRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        # Build a temporary AWS connection from the request.
        aws_connection = AWSConnection(
            access_key_id=request.access_key_id,
            secret_access_key=request.get_secret(),
            region=request.region,
            session_token=request.get_session_token(),
        )

        # Create the session and check the credentials before scanning.
        identity = aws_connection.verify_connection()

        # The collector uses the same authenticated session.
        collector = IAMCollector(
            aws_connection=aws_connection
        )

        collected_data = collector.collect_all()

        # Run your existing IAM analysis and risk engine.
        analysis_result = evaluate_scan(collected_data)

        # Attack-path analysis: pure, read-only graph analysis over the
        # data already collected above. Makes no additional AWS calls and
        # performs no action — it only chains existing findings into
        # "what could an attacker reach from here" paths.
        analysis_result["attack_paths"] = find_attack_paths(collected_data)

        # Save only the scan results, never the AWS credentials.
        saved_scan = save_scan(
            db=db,
            profile_name=f"account-{identity['account_id']}",
            result=analysis_result,
            owner_id=user.id,
        )

        return format_scan(saved_scan)

    except AWSConnectionError as error:
        raise HTTPException(
            status_code=400,
            detail=f"AWS connection failed: {error}",
        )

    except Exception:
        # Print the full traceback in the backend terminal.
        logger.exception("IAM scan failed")

        raise HTTPException(
            status_code=500,
            detail="Scan failed. Check backend logs.",
        )


@router.get("/latest")
def latest_scan(db: Session = Depends(get_db)):
    scan = get_latest_scan(db, user.id)

    if not scan:
        raise HTTPException(
            status_code=404,
            detail="No scans found.",
        )

    return format_scan(scan)


@router.get("/history")
def scan_history(
    limit: int = 50,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if limit < 1 or limit > 100:
        raise HTTPException(
            status_code=400,
            detail="Limit must be between 1 and 100.",
        )

    scans = get_scan_history(db, user.id, limit=limit)

    return [
        {
            "scan_id": scan.scan_id,
            "profile_name": scan.profile_name,
            "status": scan.status,
            "started_at": scan.started_at,
            "completed_at": scan.completed_at,
            "total_findings": scan.total_findings,
            "risk_score": scan.risk_score,
            "risk_level": scan.risk_level,
        }
        for scan in scans
    ]


@router.get("/{scan_id}/attack-paths")
def scan_attack_paths(
    scan_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """
    Returns the attack-path graph computed at scan time: chains of
    existing findings ("User X can assume Role Y, which can PassRole to
    a Lambda with AdminAccess") rather than a flat finding list. Purely
    derived from data already stored with the scan — no new AWS calls.
    """

    scan = (
        get_latest_scan(db, user.id)
        if scan_id == "latest"
        else get_scan_by_id(db, scan_id, user.id)
    )

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    result = scan.result_data or {}

    return {
        "scan_id": scan.scan_id,
        "attack_paths": result.get("attack_paths", []),
    }


@router.post("/{scan_id}/attack-paths/validate")
def validate_scan_attack_paths(
    scan_id: str,
    request: ScanRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """
    Confirms (or disproves) each attack path using AWS's own
    `iam:SimulatePrincipalPolicy` evaluator. This is a dry-run policy
    check: AWS reports what WOULD be allowed, without performing any
    action, assuming any role, or creating any credential. Requires
    fresh read-only AWS credentials because simulation is a live AWS
    API call; the scanning identity needs only
    iam:SimulatePrincipalPolicy, nothing else.
    """

    scan = (
        get_latest_scan(db, user.id)
        if scan_id == "latest"
        else get_scan_by_id(db, scan_id, user.id)
    )

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    attack_paths = (scan.result_data or {}).get("attack_paths", [])

    if not attack_paths:
        return {"scan_id": scan.scan_id, "validated_paths": []}

    try:
        aws_connection = AWSConnection(
            access_key_id=request.access_key_id,
            secret_access_key=request.get_secret(),
            region=request.region,
            session_token=request.get_session_token(),
        )

        aws_connection.verify_connection()

        iam_client = aws_connection.session.client(
            "iam", region_name=aws_connection.region
        )

        # Cap how many paths get live-validated in one call to keep this
        # fast and to limit API usage on the account being assessed.
        validated = [
            validate_attack_path(iam_client, path)
            for path in attack_paths[:10]
        ]

        return {"scan_id": scan.scan_id, "validated_paths": validated}

    except AWSConnectionError as error:
        raise HTTPException(
            status_code=400,
            detail=f"AWS connection failed: {error}",
        )

    except Exception:
        logger.exception("Attack-path validation failed")
        raise HTTPException(
            status_code=500,
            detail="Validation failed. Check backend logs.",
        )


@router.get("/{scan_id}")
def scan_by_id(
    scan_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scan = get_scan_by_id(db, scan_id, user.id)

    if not scan:
        raise HTTPException(
            status_code=404,
            detail="Scan not found.",
        )

    return format_scan(scan)
