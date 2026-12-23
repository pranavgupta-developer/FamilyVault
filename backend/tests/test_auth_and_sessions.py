"""Tests for user registration, Argon2id password hashing, login, and session management."""

from collections.abc import Callable
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.base import Base
from app.db.session import build_engine, get_db
from app.main import create_app
from app.modules.auth.models import UserSession
from app.modules.users.models import User

STRONG_PASSWORD = "CorrectHorse99BatteryStaple"


def test_register_hashes_password_with_argon2id_and_sets_cookie(
    client: TestClient,
    db_session: Session,
) -> None:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "Alice@Example.com",
            "full_name": "Alice Sharma",
            "password": STRONG_PASSWORD,
        },
    )
    assert response.status_code == 201
    payload = response.json()
    assert payload["email"] == "alice@example.com"
    assert payload["full_name"] == "Alice Sharma"
    assert "familyvault_session" in client.cookies

    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None
    assert user.password_hash.startswith("$argon2id$")
    assert STRONG_PASSWORD not in user.password_hash

    session_row = db_session.scalar(select(UserSession).where(UserSession.user_id == user.id))
    assert session_row is not None
    assert session_row.token_hash != client.cookies["familyvault_session"]


def test_weak_password_and_duplicate_email_are_rejected(client: TestClient) -> None:
    weak_resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "bob@example.com",
            "full_name": "Bob",
            "password": "short",
        },
    )
    assert weak_resp.status_code == 422

    first = client.post(
        "/api/v1/auth/register",
        json={
            "email": "bob@example.com",
            "full_name": "Bob",
            "password": STRONG_PASSWORD,
        },
    )
    assert first.status_code == 201

    duplicate = client.post(
        "/api/v1/auth/register",
        json={
            "email": "BOB@example.com",
            "full_name": "Bob Clone",
            "password": STRONG_PASSWORD,
        },
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "email_already_registered"


def test_login_logout_and_profile_update(make_client: Callable[[], TestClient]) -> None:
    c1 = make_client()
    assert c1.get("/api/v1/users/me").status_code == 401

    reg = c1.post(
        "/api/v1/auth/register",
        json={
            "email": "alice@example.com",
            "full_name": "Alice",
            "password": STRONG_PASSWORD,
        },
    )
    assert reg.status_code == 201

    me = c1.get("/api/v1/users/me")
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "alice@example.com"

    updated = c1.patch("/api/v1/users/me", json={"full_name": "Alice S."})
    assert updated.status_code == 200
    assert updated.json()["full_name"] == "Alice S."

    assert c1.post("/api/v1/auth/logout").status_code == 204
    assert c1.get("/api/v1/users/me").status_code == 401

    c2 = make_client()
    bad_pw = c2.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword1234"},
    )
    assert bad_pw.status_code == 401

    unknown = c2.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": STRONG_PASSWORD},
    )
    assert unknown.status_code == 401
    assert bad_pw.json()["error"]["message"] == unknown.json()["error"]["message"]

    good_login = c2.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": STRONG_PASSWORD},
    )
    assert good_login.status_code == 200
    assert c2.get("/api/v1/users/me").status_code == 200


def test_session_listing_and_cross_user_revocation_isolation(
    make_client: Callable[[], TestClient],
) -> None:
    alice_1 = make_client()
    alice_2 = make_client()
    bob = make_client()

    alice_1.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "full_name": "Alice", "password": STRONG_PASSWORD},
    )
    login_2 = alice_2.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": STRONG_PASSWORD},
    )
    alice_2_session_id = login_2.json()["session_id"]

    bob.post(
        "/api/v1/auth/register",
        json={"email": "bob@example.com", "full_name": "Bob", "password": STRONG_PASSWORD},
    )

    # Bob cannot revoke Alice's session.
    cross_revoke = bob.delete(f"/api/v1/auth/sessions/{alice_2_session_id}")
    assert cross_revoke.status_code == 404
    assert alice_2.get("/api/v1/users/me").status_code == 200

    # Alice lists both of her sessions and revokes session 2.
    sessions = alice_1.get("/api/v1/auth/sessions")
    assert sessions.status_code == 200
    assert len(sessions.json()) == 2
    assert sum(1 for s in sessions.json() if s["is_current"]) == 1

    revoke = alice_1.delete(f"/api/v1/auth/sessions/{alice_2_session_id}")
    assert revoke.status_code == 204
    assert alice_2.get("/api/v1/users/me").status_code == 401
    assert alice_1.get("/api/v1/users/me").status_code == 200


def test_self_registration_disabled_after_bootstrap_allows_invite_only(tmp_path: Path) -> None:
    from sqlalchemy.orm import sessionmaker

    settings = Settings(
        app_env="test",
        database_url=f"sqlite:///{tmp_path / 'invite_only.db'}",
        allow_self_registration=False,
    )
    engine = build_engine(settings.database_url)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    app = create_app(settings_override=settings)

    def override_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db

    with TestClient(app) as admin_client, TestClient(app) as stranger_client:
        # First bootstrap user succeeds even when allow_self_registration=False.
        first = admin_client.post(
            "/api/v1/auth/register",
            json={"email": "admin@example.com", "full_name": "Admin", "password": STRONG_PASSWORD},
        )
        assert first.status_code == 201

        # Second uninvited self-registration is blocked.
        second = stranger_client.post(
            "/api/v1/auth/register",
            json={
                "email": "stranger@example.com",
                "full_name": "Stranger",
                "password": STRONG_PASSWORD,
            },
        )
        assert second.status_code == 403
        assert second.json()["error"]["code"] == "self_registration_disabled"

    engine.dispose()
