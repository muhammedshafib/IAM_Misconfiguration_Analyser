from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth import service
from app.auth.service import get_current_user
from app.database.auth_db import get_auth_db
from app.models.auth import LoginSession, User
from app.schemas.auth import LoginRequest, RegisterRequest

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _user_json(user: User):
    return {"id": user.id, "username": user.username}


def _login_response(token, exp, user):
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": exp,
        "user": _user_json(user),
    }


@router.post("/register")
def register(body: RegisterRequest, request: Request,
             db: Session = Depends(get_auth_db)):
    """Public. Everyone creates their own account."""
    user = service.create_user(db, body.username, body.password)
    service.log_event(db, "registered", user.username, request, user_id=user.id)
    token, exp, user = service.authenticate(db, body.username, body.password, request)
    return _login_response(token, exp, user)


@router.post("/login")
def login(body: LoginRequest, request: Request, db: Session = Depends(get_auth_db)):
    token, exp, user = service.authenticate(db, body.username, body.password, request)
    return _login_response(token, exp, user)


@router.post("/logout")
def logout(request: Request, user: User = Depends(get_current_user),
           db: Session = Depends(get_auth_db)):
    session = db.get(LoginSession, request.state.session_id)
    if session and session.revoked_at is None:
        session.revoked_at = service.utcnow()
        db.commit()
    service.log_event(db, "logout", user.username, request, user_id=user.id)
    return {"success": True}


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    return _user_json(user)
