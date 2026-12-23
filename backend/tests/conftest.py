"""Shared pytest fixtures for FamilyVault backend tests."""

from collections.abc import Callable, Generator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db import models as _models  # noqa: F401
from app.db.base import Base
from app.db.session import build_engine, get_db
from app.main import create_app


class CsrfTestClient(TestClient):
    """TestClient that mimics browser double-submit CSRF cookie->header forwarding."""

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            csrf_cookie = self.cookies.get("familyvault_csrf")
            headers = dict(kwargs.pop("headers", None) or {})
            if csrf_cookie and "X-CSRF-Token" not in headers and "x-csrf-token" not in headers:
                headers["X-CSRF-Token"] = csrf_cookie
            kwargs["headers"] = headers
        return super().request(method, url, **kwargs)


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    """Provide isolated test settings backed by a temporary SQLite database."""
    db_file = tmp_path / "test_familyvault.db"
    return Settings(
        app_env="test",
        debug=True,
        log_level="DEBUG",
        database_url=f"sqlite:///{db_file}",
        storage_local_path=str(tmp_path / "storage"),
        cors_origins=["http://localhost:5173"],
        rate_limit_auth_max_requests=100,
        rate_limit_api_max_requests=1000,
    )


@pytest.fixture
def app(test_settings: Settings) -> Generator[FastAPI, None, None]:
    """Create a FastAPI app configured with an isolated test database."""
    engine = build_engine(test_settings.database_url)
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    fastapi_app = create_app(settings_override=test_settings)

    def override_get_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = override_get_db
    fastapi_app.state.testing_session_factory = TestingSessionLocal
    try:
        yield fastapi_app
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


@pytest.fixture
def db_session(app: FastAPI) -> Generator[Session, None, None]:
    """Provide direct database session access for test assertions."""
    session_factory = app.state.testing_session_factory
    session = session_factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def make_client(app: FastAPI) -> Generator[Callable[[], TestClient], None, None]:
    """Factory to create multiple independent cookie-isolated TestClients."""
    created_clients: list[TestClient] = []

    def _factory() -> TestClient:
        c = CsrfTestClient(app)
        c.__enter__()
        created_clients.append(c)
        return c

    try:
        yield _factory
    finally:
        for c in created_clients:
            c.__exit__(None, None, None)


@pytest.fixture
def client(app: FastAPI) -> Generator[TestClient, None, None]:
    """Provide a synchronous FastAPI TestClient."""
    with CsrfTestClient(app) as test_client:
        yield test_client
