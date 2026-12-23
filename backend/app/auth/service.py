"""Login business logic: lockout, sessions, event logging, current-user dependency."""

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.audit_log import write_event
from app.auth.crypto import (
    DUMMY_HASH,
    TOKEN_TTL_SECONDS,
    create_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.database.auth_db import get_auth_db
from app.models.auth import LoginEvent, LoginSession, User

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
LAST_SEEN_UPDATE_SECONDS = 60


def utcnow():
    return datetime.now(timezone.utc)


def as_utc(value):
    """SQLite returns naive datetimes; they are always stored as UTC."""
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def iso(value):
    value = as_utc(value)
    return value.isoformat().replace("+00:00", "Z") if value else None


def client_info(request: Request):
    ip = request.client.host if request.client else None
    agent = (request.headers.get("user-agent") or "")[:255] or None
    return ip, agent


def log_event(db: Session, event_type: str, username: str, request: Request,
              user_id=None, detail=None):
    ip, agent = client_info(request)
    db.add(LoginEvent(
        event_type=event_type,
        username=username[:50],
        user_id=user_id,
        ip_address=ip,
        user_agent=agent,
        detail=detail,
    ))
    db.commit()
    write_event(event_type, username[:50], ip, agent, detail)


def create_user(db: Session, username: str, password: str) -> User:
    taken = HTTPException(status_code=409, detail="That username is not available.")
    if db.query(User).filter(User.username == username).first():
        raise taken
    user = User(username=username, password_hash=hash_password(password))
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise taken
    db.refresh(user)
    return user


def _recent_failures(db: Session, username: str) -> int:
    since = utcnow() - timedelta(minutes=LOCKOUT_MINUTES)
    return (
        db.query(func.count(LoginEvent.id))
        .filter(
            LoginEvent.username == username,
            LoginEvent.event_type == "login_failed",
            LoginEvent.created_at >= since,
        )
        .scalar()
        or 0
    )


def authenticate(db: Session, username: str, password: str, request: Request):
    """
    Verifies credentials, records the event, and returns (token, expires_at, user).
    Raises HTTPException on any failure. The error message is identical for
    "unknown user" and "wrong password" so usernames cannot be enumerated.
    """
    if _recent_failures(db, username) >= MAX_FAILED_ATTEMPTS:
        log_event(db, "account_locked", username, request,
                  detail="Too many failed attempts; login blocked")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed attempts. Try again in {LOCKOUT_MINUTES} minutes.",
        )

    user = db.query(User).filter(User.username == username).first()

    # Always run one scrypt verification so timing does not reveal valid usernames.
    password_ok = verify_password(password, user.password_hash if user else DUMMY_HASH)

    if not user or not password_ok or not user.is_active:
        reason = (
            "Unknown username" if not user
            else "Account disabled" if not user.is_active
            else "Wrong password"
        )
        log_event(db, "login_failed", username, request,
                  user_id=user.id if user else None, detail=reason)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    session_id = str(uuid.uuid4())
    token, exp = create_token(user.id, user.username, session_id)
    ip, agent = client_info(request)

    db.add(LoginSession(
        id=session_id,
        user_id=user.id,
        expires_at=datetime.fromtimestamp(exp, tz=timezone.utc),
        ip_address=ip,
        user_agent=agent,
    ))
    user.last_login_at = utcnow()
    db.commit()

    log_event(db, "login_success", user.username, request, user_id=user.id)
    return token, exp, user


def _bearer_token(request: Request):
    header = request.headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    return value.strip() if scheme.lower() == "bearer" and value.strip() else None


def get_current_user(request: Request, db: Session = Depends(get_auth_db)) -> User:
    """FastAPI dependency: requires a valid, unrevoked, unexpired session."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    token = _bearer_token(request)
    payload = decode_token(token) if token else None
    if not payload:
        raise unauthorized

    session = db.get(LoginSession, payload.get("jti"))
    if (
        not session
        or session.revoked_at is not None
        or as_utc(session.expires_at) < utcnow()
    ):
        raise unauthorized

    user = db.get(User, session.user_id)
    if not user or not user.is_active:
        raise unauthorized

    if (utcnow() - as_utc(session.last_seen_at)).total_seconds() > LAST_SEEN_UPDATE_SECONDS:
        session.last_seen_at = utcnow()
        db.commit()

    request.state.session_id = session.id
    return user
