
from fastapi import APIRouter, HTTPException

from app.schemas.connection import AWSConnectionRequest

from app.collector.aws_connection import (
    AWSConnection,
    AWSConnectionError,
)


router = APIRouter(
    prefix="/api/connection",
    tags=["AWS Connection"],
)


@router.post("/test")
def test_aws_connection(request: AWSConnectionRequest):

    try:
        aws_connection = AWSConnection(
            access_key_id=request.access_key_id,
            secret_access_key=request.get_secret(),
            region=request.region,
            session_token=request.get_session_token(),
        )

        connection_details = aws_connection.verify_connection()

        return {
            "success": True,
            "message": "AWS connection successful",
            "data": connection_details,
        }

    except AWSConnectionError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Internal error during AWS connection.",
        )
