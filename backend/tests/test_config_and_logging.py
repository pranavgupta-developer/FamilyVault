"""Tests for environment configuration, error handling, and log redaction."""

import json
import logging

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.exceptions import AppError
from app.core.logging import JsonFormatter, redact_sensitive_data


def test_cors_origins_parses_comma_separated_string() -> None:
    settings = Settings(cors_origins="http://localhost:5173, https://vault.local")
    assert settings.cors_origins == ["http://localhost:5173", "https://vault.local"]


def test_sensitive_data_is_redacted_recursively() -> None:
    raw = {
        "user": "alice",
        "password": "super-secret-password",
        "nested": {
            "private_key": "pem-data",
            "decryption_key": "aes-key",
            "safe_field": "visible",
        },
        "items": [{"token": "jwt-value"}, {"filename": "passport.pdf"}],
    }
    redacted = redact_sensitive_data(raw)
    assert redacted["user"] == "alice"
    assert redacted["password"] == "[REDACTED]"
    assert redacted["nested"]["private_key"] == "[REDACTED]"
    assert redacted["nested"]["decryption_key"] == "[REDACTED]"
    assert redacted["nested"]["safe_field"] == "visible"
    assert redacted["items"][0]["token"] == "[REDACTED]"
    assert redacted["items"][1]["filename"] == "passport.pdf"


def test_json_formatter_outputs_valid_json_with_redaction() -> None:
    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="familyvault.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Testing log entry",
        args=(),
        exc_info=None,
    )
    record.secret_key = "should-never-appear"
    record.action = "health_check"

    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "INFO"
    assert parsed["message"] == "Testing log entry"
    assert parsed["extra"]["secret_key"] == "[REDACTED]"
    assert parsed["extra"]["action"] == "health_check"


def test_app_error_returns_uniform_json_structure(app: FastAPI, client: TestClient) -> None:
    @app.get("/_test/error")
    def trigger_error() -> None:
        raise AppError(message="Invalid state", code="invalid_state", status_code=409)

    response = client.get("/_test/error")
    assert response.status_code == 409
    body = response.json()
    assert body["error"]["code"] == "invalid_state"
    assert body["error"]["message"] == "Invalid state"
    assert body["error"]["request_id"]
