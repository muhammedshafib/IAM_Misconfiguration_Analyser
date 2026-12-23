from typing import Any, Optional
from pydantic import BaseModel, Field


class Finding(BaseModel):
    finding_id: str
    check_id: str
    title: str
    severity: str
    resource_type: str
    resource_name: str
    resource_arn: Optional[str] = None
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    recommendation: str
    status: str = "open"