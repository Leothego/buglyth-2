import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

from codesentinel.backend.app.api import app


def test_api_analyze_snippet_returns_report() -> None:
    client = TestClient(app)
    response = client.post(
        "/api/analyze",
        json={
            "snippet": "def login(user):\n    return user",
            "language": "python",
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["total_files_analyzed"] >= 1
    assert payload["findings"] is not None


def test_signup_creates_user_profile() -> None:
    client = TestClient(app)
    response = client.post(
        "/api/signup",
        json={
            "email": "new-user@example.com",
            "password": "super-secret-password",
        },
    )

    assert response.status_code == 201
    payload = response.json()
    assert payload["user"]["email"] == "new-user@example.com"
    assert payload["user"]["name"] == "new-user"


def test_signup_rejects_duplicate_email() -> None:
    client = TestClient(app)
    client.post(
        "/api/signup",
        json={
            "email": "duplicate@example.com",
            "password": "pw123",
        },
    )

    response = client.post(
        "/api/signup",
        json={
            "email": "duplicate@example.com",
            "password": "pw456",
        },
    )

    assert response.status_code == 409
    assert response.json()["detail"] == "User already exists"
