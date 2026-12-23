"""
Separate, persistent SQLite database for users, sessions and login events.

The scan database in connection.py is in-memory and is wiped on every
restart. Accounts and the login audit trail must survive restarts, so they
live in their own file: backend/data/auth.db (git-ignored via *.db).
"""

from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

DATA_DIR = Path(__file__).resolve().parents[2] / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

AUTH_DATABASE_URL = f"sqlite:///{DATA_DIR / 'auth.db'}"

auth_engine = create_engine(
    AUTH_DATABASE_URL,
    connect_args={"check_same_thread": False},
)

AuthSessionLocal = sessionmaker(
    bind=auth_engine,
    autocommit=False,
    autoflush=False,
)

AuthBase = declarative_base()


def get_auth_db():
    db = AuthSessionLocal()
    try:
        yield db
    finally:
        db.close()
