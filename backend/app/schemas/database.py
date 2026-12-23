from datetime import datetime
from typing import Any
from typing import Literal
from pydantic import BaseModel, ConfigDict


class FindingStatusUpdate(BaseModel):
    status: Literal[
        "open",
        "acknowledged",
        "resolved",
        "false_positive"
    ]


class FindingResponse(BaseModel):

    model_config = ConfigDict(
        from_attributes=True
    )

    finding_id: str
    scan_id: str

    check_id: str | None = None

    title: str

    resource_name: str | None = None

    resource_type: str | None = None

    resource_arn: str | None = None

    severity: str

    status: str

    risk_points: int

    description: str | None = None

    evidence: Any = None

    recommendation: str | None = None

    created_at: datetime

    updated_at: datetime