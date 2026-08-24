"""Security-focused tests.

Verifies that passwords are never logged, never echoed in error responses,
never persisted by the frontend, and that the generator uses a CSPRNG.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.logging_utils import SensitiveDataFilter
from backend.main import app

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FRONTEND_JS = PROJECT_ROOT / "frontend" / "js" / "app.js"
FRONTEND_HTML = PROJECT_ROOT / "frontend" / "index.html"
GENERATOR_SOURCE = PROJECT_ROOT / "backend" / "generator.py"

SECRET = "Sup3r-Secret-P4ssword!42"


class CapturingHandler(logging.Handler):
    """Collects formatted log records so tests can inspect them."""

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.messages.append(record.getMessage())
        except Exception:  # pragma: no cover - defensive
            pass

    @property
    def text(self) -> str:
        return "\n".join(self.messages)


@pytest.fixture()
def captured_logs():
    handler = CapturingHandler()
    loggers = [logging.getLogger()] + [
        logging.getLogger(name)
        for name in ("backend", "uvicorn", "uvicorn.access", "uvicorn.error")
    ]
    previous_levels = {logger.name: logger.level for logger in loggers}
    for logger in loggers:
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
    yield handler
    for logger in loggers:
        logger.removeHandler(handler)
        logger.setLevel(previous_levels[logger.name])


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


class TestNoPasswordLogging:
    def test_analyze_does_not_log_password(self, client, captured_logs):
        response = client.post("/api/analyze", json={"password": SECRET})
        assert response.status_code == 200
        assert SECRET not in captured_logs.text

    def test_generate_does_not_log_generated_password(self, client, captured_logs):
        response = client.post("/api/generate", json={"length": 32})
        assert response.status_code == 200
        generated = response.json()["password"]
        assert SECRET not in captured_logs.text
        assert generated not in captured_logs.text

    def test_validation_error_does_not_log_password(self, client, captured_logs):
        oversized = SECRET * 100  # exceeds MAX_PASSWORD_LENGTH -> 422
        response = client.post("/api/analyze", json={"password": oversized})
        assert response.status_code == 422
        assert SECRET not in captured_logs.text

    def test_internal_error_does_not_log_or_leak_password(
        self, captured_logs, monkeypatch
    ):
        import backend.main as main_module
        from fastapi.testclient import TestClient as _TestClient

        def exploding_analyse(_password):
            raise RuntimeError("boom - simulated failure")

        monkeypatch.setattr(main_module, "analyse", exploding_analyse)
        # Starlette's ServerErrorMiddleware re-raises after sending the 500,
        # so the transport must not propagate it here.
        client = _TestClient(main_module.app, raise_server_exceptions=False)
        response = client.post("/api/analyze", json={"password": SECRET})
        assert response.status_code == 500
        assert SECRET not in captured_logs.text
        assert response.json() == {"detail": "Internal server error."}

    def test_sensitive_data_filter_redacts_assignments(self):
        record = logging.LogRecord(
            name="test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg='Request failed password=hunter2 status=400',
            args=None,
            exc_info=None,
        )
        SensitiveDataFilter().filter(record)
        assert "hunter2" not in record.getMessage()
        assert "[REDACTED]" in record.getMessage()


def strip_js_comments(source: str) -> str:
    """Remove JS comments so documentation text cannot trip the scan."""
    import re

    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", source)


class TestNoPersistence:
    def test_frontend_never_uses_browser_storage(self):
        js_source = strip_js_comments(FRONTEND_JS.read_text(encoding="utf-8"))
        html_source = FRONTEND_HTML.read_text(encoding="utf-8")
        forbidden = (
            "localStorage",
            "sessionStorage",
            "document.cookie",
            "indexedDB",
        )
        for token in forbidden:
            assert token not in js_source, f"frontend must not use {token}"
            assert token not in html_source, f"frontend must not use {token}"

    def test_frontend_makes_no_external_requests(self):
        js_source = FRONTEND_JS.read_text(encoding="utf-8")
        assert "https://" not in js_source
        assert "http://" not in js_source
        # All API calls are same-origin relative paths.
        assert '"/api/analyze"' in js_source
        assert '"/api/generate"' in js_source

    def test_generator_relies_on_csprng(self):
        source = GENERATOR_SOURCE.read_text(encoding="utf-8")
        assert "import secrets" in source
        assert "import random\n" not in source
        assert "from random" not in source


class TestErrorResponsesSafe:
    def test_validation_errors_do_not_echo_input_values(self, client):
        secret_value = "echo-me-not-123456"
        response = client.post("/api/analyze", json={"password": secret_value * 150})
        assert response.status_code == 422
        body = response.text
        assert secret_value not in body
        assert "input" not in body

    def test_unknown_route_returns_json_not_traceback(self, client):
        response = client.get("/api/nonexistent")
        assert response.status_code == 404
        assert "Traceback" not in response.text
