from fastapi.testclient import TestClient
from app.main import app


def test_client():
    return TestClient(app, base_url="http://127.0.0.1")


def test_health_endpoint_is_public():
    client = test_client()

    response = client.get("/health")

    assert response.status_code == 200


def test_rejects_non_local_host():
    client = test_client()

    response = client.get(
        "/",
        headers={"host": "attacker.example"}
    )

    assert response.status_code == 403


def test_rejects_untrusted_origin():
    client = test_client()

    response = client.get(
        "/health",
        headers={"origin": "https://attacker.example"}
    )

    assert response.status_code == 403


def test_accepts_local_origin():
    client = test_client()

    response = client.get(
        "/health",
        headers={"origin": "http://localhost:5173"}
    )

    assert response.status_code == 200


def test_scan_requires_login():
    client = test_client()

    response = client.post(
        "/api/scan/start",
        json={}
    )

    # Analysis routes now require a signed-in user (see tests/test_auth.py
    # for the full login test-suite, including the AWS-credential check).
    assert response.status_code == 401


def test_connection_requires_login():
    client = test_client()

    response = client.post(
        "/api/connection/test",
        json={}
    )

    assert response.status_code == 401