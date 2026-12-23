from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String

from app.database.auth_db import AuthBase


def utcnow():
    return datetime.now(timezone.utc)


class User(AuthBase):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="user")  # unused: all accounts are equal
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_login_at = Column(DateTime(timezone=True), nullable=True)


class LoginSession(AuthBase):
    """One row per issued token. Lets logout revoke it."""

    __tablename__ = "login_sessions"

    id = Column(String(36), primary_key=True)  # token jti
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    last_seen_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(255), nullable=True)


class LoginEvent(AuthBase):
    """Used internally for lockout. Never exposed through the API."""

    __tablename__ = "login_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    # login_success | login_failed | logout | account_locked | registered
    event_type = Column(String(30), nullable=False, index=True)
    username = Column(String(50), nullable=False, index=True)
    user_id = Column(Integer, nullable=True)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(255), nullable=True)
    detail = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
