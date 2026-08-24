"""API endpoint tests using FastAPI's TestClient."""

from __future__ import annotations

import string

import pytest
from fastapi.testclient import TestClient

from backend.config import MAX_GENERATOR_LENGTH, MAX_PASSWORD_LENGTH, MIN_GENERATOR_LENGTH
from backend.main import app


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


class TestHealth:
    def test_health(self, client):
        response = client.get("/api/health")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}


class TestAnalyzeEndpoint:
    def test_valid_password(self, client):
        response = client.post("/api/analyze", json={"password": "Abc123!@"})
        assert response.status_code == 200
        data = response.json()
        assert data["length"] == 8
        assert data["uppercase_count"] == 1
        assert data["lowercase_count"] == 2
        assert data["digit_count"] == 3
        assert data["special_count"] == 2
        assert isinstance(data["entropy_bits"], float)
        assert data["strength"] in {
            "very_weak", "weak", "moderate", "strong", "very_strong"
        }
        assert isinstance(data["issues"], list)

    def test_response_does_not_echo_password(self, client):
        secret = "My-V3ry-S3cret-Password!"
        response = client.post("/api/analyze", json={"password": secret})
        assert secret not in response.text
        assert "password" not in {key.lower() for key in response.json()}

    def test_empty_string_accepted(self, client):
        response = client.post("/api/analyze", json={"password": ""})
        assert response.status_code == 200
        data = response.json()
        assert data["length"] == 0
        assert data["strength"] == "very_weak"
        assert any(issue["code"] == "EMPTY" for issue in data["issues"])

    def test_unicode_password(self, client):
        response = client.post("/api/analyze", json={"password": "Pässwörd✨99"})
        assert response.status_code == 200
        assert response.json()["length"] == len("Pässwörd✨99")

    def test_oversized_password_rejected_without_echo(self, client):
        oversized = "Zq9!" * (MAX_PASSWORD_LENGTH // 4 + 10)
        response = client.post("/api/analyze", json={"password": oversized})
        assert response.status_code == 422
        # The submitted value must never be reflected back.
        assert oversized not in response.text
        assert not any(
            "input" in error for error in response.json()["detail"]
        )

    def test_missing_field(self, client):
        # Field *names* may appear in validation errors; submitted *values*
        # must never be echoed back.
        response = client.post("/api/analyze", json={})
        assert response.status_code == 422
        assert any(
            "missing" in error.get("type", "")
            for error in response.json()["detail"]
        )
        assert "input" not in response.text

    def test_wrong_type_rejected(self, client):
        response = client.post("/api/analyze", json={"password": 12345})
        assert response.status_code == 422


class TestGenerateEndpoint:
    def test_default_generation(self, client):
        response = client.post("/api/generate", json={})
        assert response.status_code == 200
        password = response.json()["password"]
        assert len(password) == 16
        assert any(c.islower() for c in password)
        assert any(c.isupper() for c in password)
        assert any(c.isdigit() for c in password)
        assert any(c in string.punctuation for c in password)

    def test_custom_length(self, client):
        response = client.post("/api/generate", json={"length": 64})
        assert len(response.json()["password"]) == 64

    def test_respects_disabled_categories(self, client):
        response = client.post(
            "/api/generate",
            json={
                "length": 32,
                "use_lowercase": True,
                "use_uppercase": False,
                "use_numbers": False,
                "use_specials": False,
            },
        )
        password = response.json()["password"]
        assert password.islower()

    @pytest.mark.parametrize("bad_length", [MIN_GENERATOR_LENGTH - 1, MAX_GENERATOR_LENGTH + 1, 0, -5])
    def test_invalid_length_rejected(self, client, bad_length):
        response = client.post("/api/generate", json={"length": bad_length})
        assert response.status_code == 422

    def test_no_categories_rejected(self, client):
        response = client.post(
            "/api/generate",
            json={
                "use_lowercase": False,
                "use_uppercase": False,
                "use_numbers": False,
                "use_specials": False,
            },
        )
        assert response.status_code == 422


class TestDocsAndFrontend:
    def test_docs_available(self, client):
        assert client.get("/api/docs").status_code == 200
        assert client.get("/openapi.json").status_code == 200

    def test_frontend_served_at_root(self, client):
        response = client.get("/")
        assert response.status_code == 200
        assert "Password Security Analyzer" in response.text

    def test_frontend_assets_served(self, client):
        assert client.get("/css/style.css").status_code == 200
        assert client.get("/js/app.js").status_code == 200


class TestCors:
    def _preflight(self, client, origin):
        return client.options(
            "/api/analyze",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )

    def test_allowed_origin_gets_cors_headers(self, client):
        response = self._preflight(client, "http://localhost:8000")
        assert response.headers.get("access-control-allow-origin") == "http://localhost:8000"

    def test_disallowed_origin_gets_no_allow_header(self, client):
        response = self._preflight(client, "http://evil.example.com")
        assert "access-control-allow-origin" not in response.headers

    def test_simple_request_from_unknown_origin_not_blessed(self, client):
        response = client.post(
            "/api/health",
            headers={"Origin": "http://evil.example.com"},
        )
        assert "access-control-allow-origin" not in response.headers
