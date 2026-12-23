from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)

from sqlalchemy.orm import relationship

from app.database.connection import Base


class Finding(Base):

    __tablename__ = "findings"

    # Internal database ID
    id = Column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )

    # Finding identifier
    finding_id = Column(
        String(100),
        nullable=False,
        index=True,
    )

    # Related scan ID
    scan_id = Column(
        String(36),
        ForeignKey("scans.scan_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # Check identifier
    check_id = Column(
        String(100),
        nullable=True,
    )

    # Finding title
    title = Column(
        String(255),
        nullable=False,
    )

    # Resource name
    resource_name = Column(
        String(255),
        nullable=True,
    )

    # Resource type
    resource_type = Column(
        String(100),
        nullable=True,
    )

    # AWS resource ARN
    resource_arn = Column(
        String(500),
        nullable=True,
    )

    # Severity
    severity = Column(
        String(30),
        nullable=False,
        index=True,
    )

    # Finding status
    status = Column(
        String(30),
        nullable=False,
        default="open",
        index=True,
    )

    # Risk points
    risk_points = Column(
        Integer,
        nullable=False,
        default=0,
    )

    # Description
    description = Column(
        Text,
        nullable=True,
    )

    # Evidence
    evidence = Column(
        JSON,
        nullable=True,
    )

    # Recommendation
    recommendation = Column(
        Text,
        nullable=True,
    )

    # Creation time
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    # Update time
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    # Relationship with scan
    scan = relationship(
        "Scan",
        back_populates="findings",
    )