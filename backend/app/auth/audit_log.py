"""
Writes login events to a plain text file: logs/login_events.txt

The file is only readable from the project folder. No API route or page
serves it, so one user can never see another user's activity.
"""

import os
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

LOG_FILE = Path(__file__).resolve().parents[3] / "logs" / "login_events.txt"

_lock = Lock()


def _clean(value) -> str:
    """Stops user input from forging extra lines or columns in the log."""
    text = str(value) if value else "-"
    return "".join(c if c.isprintable() and c != "|" else "?" for c in text)


def write_event(event_type, username, ip=None, agent=None, detail=None):
    fields = [
        datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        event_type, username, ip, agent, detail,
    ]
    line = " | ".join(_clean(f) for f in fields) + "\n"
    with _lock:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(LOG_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(line)
