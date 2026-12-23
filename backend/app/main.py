
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from sqlalchemy import text

from app.database.connection import Base, engine
from app.database.auth_db import AuthBase, auth_engine
from app.models import Scan, Finding
from app.models import auth as _auth_models  # noqa: F401  (registers auth tables)
from app.auth.service import get_current_user

from app.api.routes.connection import router as connection_router
from app.api.routes.scan import router as scan_router
from app.api.routes.findings import router as findings_router
from app.api.routes.reports import router as reports_router
from app.api.routes.auth import router as auth_router


ALLOWED_HOSTS = {
    "127.0.0.1",
    "localhost",
}

ALLOWED_ORIGINS = {
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    AuthBase.metadata.create_all(bind=auth_engine)
    yield


app = FastAPI(
    title="AWS IAM Misconfiguration Analyzer",
    description="Analyze AWS IAM security misconfigurations.",
    version="2.0.0",
    lifespan=lifespan,
)


# Only the local React development frontend is allowed.
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(ALLOWED_ORIGINS),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.middleware("http")
async def local_request_protection(request, call_next):
    host_header = request.headers.get("host", "")
    hostname = host_header.split(":")[0].lower()

    if hostname not in ALLOWED_HOSTS:
        from fastapi.responses import JSONResponse

        return JSONResponse(
            status_code=403,
            content={"detail": "Only local backend access is allowed."},
        )

    origin = request.headers.get("origin")

    if origin and origin not in ALLOWED_ORIGINS:
        from fastapi.responses import JSONResponse

        return JSONResponse(
            status_code=403,
            content={"detail": "This browser origin is not allowed."},
        )

    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    return response


# Login, setup and logout routes are public (they enforce auth themselves).
app.include_router(auth_router)

# Every analysis route requires a signed-in user.
_protected = [Depends(get_current_user)]
app.include_router(connection_router, dependencies=_protected)
app.include_router(scan_router, dependencies=_protected)
app.include_router(findings_router, dependencies=_protected)
app.include_router(reports_router, dependencies=_protected)


@app.get("/")
def root():
    return {
        "message": "AWS IAM Misconfiguration Analyzer API is running"
    }


@app.get("/health")
def health():
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))

    return {
        "status": "healthy",
        "database": "connected",
    }
