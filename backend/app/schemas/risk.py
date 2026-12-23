from pydantic import BaseModel, Field


class RiskSummary(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    security_posture_score: int = Field(ge=0, le=100)
    risk_level: str

    total_findings: int

    severity_counts: dict[str, int]

    total_risk_points: int


class FindingStatusUpdate(BaseModel):
    status: str