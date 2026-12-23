"""Tests for health-check, readiness, headers, and system info endpoints."""

from collections.abc import Generator
from unittest.mock import MagicMock

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.db.session import get_db


def test_liveness_returns_ok(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload == {
        "status": "ok",
        "service": "FamilyVault",
        "version": "0.1.0",
        "environment": "test",
    }


def test_readiness_returns_connected_when_db_healthy(client: TestClient) -> None:
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "database": "connected",
    }


def test_readiness_returns_503_when_db_unreachable(app: FastAPI) -> None:
    broken_session = MagicMock(spec=Session)
    broken_session.execute.side_effect = OperationalError("SELECT 1", {}, Exception("db down"))

    def override_broken_db() -> Generator[Session, None, None]:
        yield broken_session

    app.dependency_overrides[get_db] = override_broken_db
    with TestClient(app) as broken_client:
        response = broken_client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "database": "disconnected",
    }


def test_system_info_returns_current_phase_metadata(client: TestClient) -> None:
    response = client.get("/api/v1/info")
    assert response.status_code == 200
    payload = response.json()
    assert payload["name"] == "FamilyVault"
    assert payload["phase"] == 10
    assert payload["e2ee_architecture"] == "client-side-ecdh-p256-aes-256-gcm-v1"


def test_security_and_request_id_headers_are_set(client: TestClient) -> None:
    response = client.get("/health", headers={"X-Request-ID": "req-test-123"})
    assert response.headers["X-Request-ID"] == "req-test-123"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
