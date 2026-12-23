"""Security hardening tests: MFA, CSRF, rate limiting, headers, audit logs, and backups."""

from collections.abc import Callable
from pathlib import Path

import pyotp
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db.base import Base
from app.db.session import build_engine, get_db
from app.main import create_app
from app.modules.storage.backup import (
    create_encrypted_backup_bytes,
    restore_encrypted_backup_bytes,
)
from app.modules.users.models import User

STRONG_PASSWORD = "CorrectHorse99BatteryStaple"


def test_totp_mfa_enrollment_login_challenge_replay_and_disable(
    make_client: Callable[[], TestClient],
    db_session: Session,
) -> None:
    alice = make_client()
    reg = alice.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "full_name": "Alice", "password": STRONG_PASSWORD},
    )
    assert reg.status_code == 201

    setup = alice.post("/api/v1/auth/mfa/setup")
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert "otpauth://totp/" in setup.json()["otpauth_uri"]

    # Secret must be encrypted at rest in DB, never stored in plaintext.
    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None
    assert user.mfa_enabled is False
    assert user.mfa_secret_encrypted is not None
    assert secret not in user.mfa_secret_encrypted

    # Wrong TOTP code fails setup verification.
    assert alice.post("/api/v1/auth/mfa/verify-setup", json={"code": "000000"}).status_code == 400

    # Valid TOTP code enables MFA.
    valid_code = pyotp.TOTP(secret).now()
    verify = alice.post("/api/v1/auth/mfa/verify-setup", json={"code": valid_code})
    assert verify.status_code == 200
    assert verify.json()["mfa_enabled"] is True

    # Fresh client login requires MFA challenge before issuing session cookie.
    alice_2 = make_client()
    login1 = alice_2.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": STRONG_PASSWORD},
    )
    assert login1.status_code == 200
    assert login1.json()["mfa_required"] is True
    challenge_token = login1.json()["mfa_challenge_token"]
    assert "familyvault_session" not in alice_2.cookies

    # Wrong MFA code is rejected.
    bad_mfa = alice_2.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_challenge_token": challenge_token, "code": "000000"},
    )
    assert bad_mfa.status_code == 401

    # Valid MFA code issues session & CSRF cookies; replaying challenge fails.
    ok_mfa = alice_2.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_challenge_token": challenge_token, "code": pyotp.TOTP(secret).now()},
    )
    assert ok_mfa.status_code == 200
    assert "familyvault_session" in alice_2.cookies
    assert alice_2.get("/api/v1/users/me").json()["user"]["mfa_enabled"] is True

    replay = make_client().post(
        "/api/v1/auth/login/mfa",
        json={"mfa_challenge_token": challenge_token, "code": pyotp.TOTP(secret).now()},
    )
    assert replay.status_code == 401

    # Revoke all other sessions from alice_2 invalidates alice's original session.
    rev_others = alice_2.post("/api/v1/auth/sessions/revoke-others")
    assert rev_others.status_code == 200
    assert rev_others.json()["revoked_count"] == 1
    assert alice.get("/api/v1/users/me").status_code == 401
    assert alice_2.get("/api/v1/users/me").status_code == 200

    # Disable MFA requires password + valid TOTP code.
    assert (
        alice_2.post(
            "/api/v1/auth/mfa/disable",
            json={"password": "WrongPassword1234", "code": pyotp.TOTP(secret).now()},
        ).status_code
        == 401
    )
    disable = alice_2.post(
        "/api/v1/auth/mfa/disable",
        json={"password": STRONG_PASSWORD, "code": pyotp.TOTP(secret).now()},
    )
    assert disable.status_code == 200
    assert disable.json()["mfa_enabled"] is False


def test_csrf_protection_blocks_missing_header_and_allows_matching_token(app: FastAPI) -> None:
    # Raw TestClient (does NOT auto-send X-CSRF-Token) simulates a cross-site request.
    with TestClient(app) as raw_client:
        reg = raw_client.post(
            "/api/v1/auth/register",
            json={
                "email": "csrf@example.com",
                "full_name": "CSRF User",
                "password": STRONG_PASSWORD,
            },
        )
        assert reg.status_code == 201
        assert "familyvault_csrf" in raw_client.cookies

        blocked = raw_client.post("/api/v1/families", json={"name": "Blocked Family"})
        assert blocked.status_code == 403
        assert blocked.json()["error"]["code"] == "csrf_validation_failed"

        wrong_hdr = raw_client.post(
            "/api/v1/families",
            json={"name": "Blocked Family"},
            headers={"X-CSRF-Token": "wrong-token"},
        )
        assert wrong_hdr.status_code == 403

        csrf_token = raw_client.cookies["familyvault_csrf"]
        allowed = raw_client.post(
            "/api/v1/families",
            json={"name": "Allowed Family"},
            headers={"X-CSRF-Token": csrf_token},
        )
        assert allowed.status_code == 201


def test_auth_rate_limiting_and_security_headers(tmp_path: Path) -> None:
    settings = Settings(
        app_env="test",
        database_url=f"sqlite:///{tmp_path / 'rl.db'}",
        rate_limit_enabled=True,
        rate_limit_auth_max_requests=3,
        rate_limit_auth_window_seconds=60,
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

    with TestClient(app) as c:
        for _ in range(3):
            r = c.post(
                "/api/v1/auth/login",
                json={"email": "x@example.com", "password": "BadPassword123"},
            )
            assert r.status_code == 401
            assert "Content-Security-Policy" in r.headers
            assert r.headers["Permissions-Policy"] == "camera=(), microphone=(), geolocation=()"

        limited = c.post(
            "/api/v1/auth/login",
            json={"email": "x@example.com", "password": "BadPassword123"},
        )
        assert limited.status_code == 429
        assert limited.json()["error"]["code"] == "rate_limit_exceeded"
        assert "Retry-After" in limited.headers

    engine.dispose()


def test_audit_logs_and_family_admin_scoping(make_client: Callable[[], TestClient]) -> None:
    alice = make_client()
    bob = make_client()

    alice.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "full_name": "Alice", "password": STRONG_PASSWORD},
    )
    family_id = alice.post("/api/v1/families", json={"name": "Audit Family"}).json()["id"]

    tok = alice.post(
        f"/api/v1/families/{family_id}/invitations",
        json={"email": "bob@example.com", "role": "member"},
    ).json()["invite_token"]
    bob.post(
        "/api/v1/auth/register-invite",
        json={"token": tok, "full_name": "Bob", "password": STRONG_PASSWORD},
    )

    alice_logs = alice.get("/api/v1/audit-logs").json()
    assert any(entry["action"] == "family_created" for entry in alice_logs)

    fam_logs = alice.get(f"/api/v1/families/{family_id}/audit-logs")
    assert fam_logs.status_code == 200
    assert any(entry["action"] == "family_created" for entry in fam_logs.json())

    # Non-admin member cannot view family-wide audit logs.
    assert bob.get(f"/api/v1/families/{family_id}/audit-logs").status_code == 403


def test_encrypted_backup_archive_creation_tamper_detection_and_restore(tmp_path: Path) -> None:
    source_dir = tmp_path / "source"
    storage_dir = source_dir / "storage_data"
    storage_dir.mkdir(parents=True)
    blob_file = storage_dir / "abc123.bin"
    blob_file.write_bytes(b"FVENC01\x01\x01encrypted-blob-payload")

    db_dump = source_dir / "familyvault.sql"
    db_dump.write_text("-- sample sql dump\nSELECT 1;\n", encoding="utf-8")

    encrypted = create_encrypted_backup_bytes(
        source_paths={"storage_data": storage_dir, "familyvault.sql": db_dump},
        passphrase="StrongBackupPassphrase!2026",
        mem_kib=1024,
    )
    assert encrypted.startswith(b"FVBKP01\x01")
    assert b"SELECT 1" not in encrypted

    # Wrong passphrase fails.
    restore_dir = tmp_path / "restored"
    try:
        restore_encrypted_backup_bytes(
            encrypted_backup=encrypted,
            passphrase="WrongBackupPassphrase!2026",
            destination_dir=restore_dir,
            mem_kib=1024,
        )
        raise AssertionError("Expected backup decryption failure")
    except Exception as exc:
        assert "wrong passphrase" in str(exc).lower()

    # Tampered archive fails.
    tampered = bytearray(encrypted)
    tampered[-1] ^= 0xFF
    try:
        restore_encrypted_backup_bytes(
            encrypted_backup=bytes(tampered),
            passphrase="StrongBackupPassphrase!2026",
            destination_dir=restore_dir,
            mem_kib=1024,
        )
        raise AssertionError("Expected tampered backup failure")
    except Exception as exc:
        assert "tampered" in str(exc).lower()

    # Valid passphrase restores files cleanly.
    extracted = restore_encrypted_backup_bytes(
        encrypted_backup=encrypted,
        passphrase="StrongBackupPassphrase!2026",
        destination_dir=restore_dir,
        mem_kib=1024,
    )
    assert "familyvault.sql" in extracted
    assert (restore_dir / "storage_data" / "abc123.bin").read_bytes() == blob_file.read_bytes()
