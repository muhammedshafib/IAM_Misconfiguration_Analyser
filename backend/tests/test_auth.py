import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.auth import audit_log
from app.database.auth_db import AuthBase, get_auth_db
from app.main import app
from app.models import auth as _auth_models  # noqa: F401


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """Each test gets its own empty login database."""
    monkeypatch.setattr(audit_log, "LOG_FILE", tmp_path / "login_events.txt")
    engine = create_engine(
        f"sqlite:///{tmp_path / 'auth_test.db'}",
        connect_args={"check_same_thread": False},
    )
    AuthBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    def override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_auth_db] = override
    yield TestClient(app, base_url="http://127.0.0.1")
    app.dependency_overrides.clear()


PASSWORD = "a-long-test-password"


def register(client, username="alice"):
    r = client.post("/api/auth/register", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def login(client, username, password=PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def test_anyone_can_register_their_own_account(client):
    register(client, "alice")
    register(client, "bob")
    assert login(client, "bob").status_code == 200


def test_duplicate_username_rejected(client):
    register(client, "alice")
    r = client.post("/api/auth/register", json={"username": "ALICE", "password": PASSWORD})
    assert r.status_code == 409


def test_protected_routes_require_login(client):
    assert client.get("/api/scan/latest").status_code == 401
    assert client.get("/api/findings").status_code == 401
    assert client.post("/api/scan/start", json={}).status_code == 401


def test_health_stays_public(client):
    assert client.get("/health").status_code == 200


def test_login_success_and_wrong_password(client):
    register(client)
    token = login(client, "alice").json()["access_token"]
    assert client.get("/api/auth/me", headers=bearer(token)).json()["username"] == "alice"
    bad = login(client, "alice", "nope")
    unknown = login(client, "ghost", "nope")
    assert bad.status_code == 401 and unknown.status_code == 401
    assert bad.json()["detail"] == unknown.json()["detail"]


def test_logout_revokes_token(client):
    token = register(client)
    assert client.post("/api/auth/logout", headers=bearer(token)).status_code == 200
    assert client.get("/api/auth/me", headers=bearer(token)).status_code == 401


def test_events_go_to_text_file_only(client):
    token = register(client)
    login(client, "alice", "wrong-password")
    text = audit_log.LOG_FILE.read_text()
    for kind in ("registered", "login_success", "login_failed"):
        assert kind in text
    assert PASSWORD not in text and "wrong-password" not in text
    for path in ("/api/auth/events", "/api/auth/sessions", "/api/auth/users"):
        assert client.get(path, headers=bearer(token)).status_code == 404


def test_log_lines_cannot_be_forged(client):
    login(client, "x\nfake | login_success", "nope")
    assert len(audit_log.LOG_FILE.read_text().splitlines()) == 1


def test_lockout_after_repeated_failures(client):
    register(client)
    for _ in range(5):
        assert login(client, "alice", "bad").status_code == 401
    assert login(client, "alice").status_code == 429


def test_tampered_token_rejected(client):
    token = register(client)
    head, body, sig = token.split(".")
    flipped = body[:-1] + ("A" if body[-1] != "A" else "B")
    assert client.get("/api/auth/me", headers=bearer(f"{head}.{flipped}.{sig}")).status_code == 401
