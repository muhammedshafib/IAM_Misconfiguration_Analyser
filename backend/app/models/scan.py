from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    DateTime,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database.connection import Base


class Scan(Base):

    __tablename__ = "scans"

    # Unique scan ID
    scan_id = Column(
        String(36),
        primary_key=True,
        index=True,
    )

    # Account that ran the scan; only that account can read it
    owner_id = Column(
        Integer,
        nullable=True,
        index=True,
    )

    # AWS profile (default used when scanning with direct credentials)
    profile_name = Column(
        String(100),
        nullable=False,
        default="direct-credentials",
    )

    # Scan status
    status = Column(
        String(30),
        nullable=False,
        default="completed",
        index=True,
    )

    # Scan start time
    started_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    # Scan completion time
    completed_at = Column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Total findings
    total_findings = Column(
        Integer,
        nullable=False,
        default=0,
    )

    # Risk score
    risk_score = Column(
        Integer,
        nullable=False,
        default=0,
    )

    # Risk level
    risk_level = Column(
        String(30),
        nullable=True,
    )

    # Resource summary
    summary = Column(
        JSON,
        nullable=True,
    )

    # Risk summary
    risk_summary = Column(
        JSON,
        nullable=True,
    )

    # Complete analyzer output
    result_data = Column(
        JSON,
        nullable=True,
    )

    # Error information
    error_message = Column(
        Text,
        nullable=True,
    )

    # Relationship with findings
    findings = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan",
    )