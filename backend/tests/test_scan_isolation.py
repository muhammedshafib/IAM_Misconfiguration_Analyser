"""One user must never see or change another user's scans."""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.connection import Base
from app.models import Scan  # noqa: F401
from app.repositories import scan_repository as repo


def test_scans_are_private_to_their_owner():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    scan = repo.save_scan(db, "acct", {"findings": [{"title": "t", "severity": "high"}]}, owner_id=1)
    finding_id = repo.get_findings(db, owner_id=1)[0].finding_id

    assert repo.get_latest_scan(db, 1).scan_id == scan.scan_id
    assert repo.get_latest_scan(db, 2) is None
    assert repo.get_scan_by_id(db, scan.scan_id, 2) is None
    assert repo.get_scan_history(db, 2) == []
    assert repo.get_findings(db, owner_id=2, scan_id=scan.scan_id) == []
    assert repo.update_finding_status(db, finding_id, "resolved", owner_id=2) is None
    db.close()
