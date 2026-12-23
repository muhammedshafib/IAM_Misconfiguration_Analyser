import os
import hmac

from dotenv import load_dotenv
from fastapi import Header, HTTPException, status


# Load environment variables from backend/.env
load_dotenv()


def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key")
):
    """
    Validate the API key sent by the frontend.
    """

    expected_api_key = os.getenv("IAM_API_KEY")

    # Reject requests if the backend key is not configured.
    if not expected_api_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured."
        )

    # Reject requests that do not include an API key.
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key is required."
        )

    # Compare keys using a timing-resistant comparison.
    if not hmac.compare_digest(
        x_api_key,
        expected_api_key
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key."
        )

    return True