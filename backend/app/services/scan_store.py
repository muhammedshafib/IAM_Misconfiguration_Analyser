from datetime import datetime, timezone
from threading import Lock


_scans = {}
_latest_scan_id = None
_store_lock = Lock()


def save_scan(scan_id: str, scan_result: dict) -> None:
    global _latest_scan_id

    with _store_lock:
        _scans[scan_id] = scan_result
        _latest_scan_id = scan_id


def get_scan(scan_id: str) -> dict | None:
    with _store_lock:
        return _scans.get(scan_id)


def get_latest_scan() -> dict | None:
    with _store_lock:
        if _latest_scan_id is None:
            return None

        return _scans.get(_latest_scan_id)


def get_all_scans() -> list[dict]:
    with _store_lock:
        return list(_scans.values())