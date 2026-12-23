"""Tests for Phase 8 production hardening, monitoring, worker, and backup CLI."""

import hashlib
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.cli import create_backup_archive, verify_backup_archive
from app.core.config import Settings
from app.core.security import hash_password
from app.main import create_app
from app.modules.auth.models import MfaChallenge, UserSession
from app.modules.storage.backup import restore_encrypted_backup_bytes
from app.modules.users.models import User
from app.worker import run_worker_cycle


def test_production_settings_validation_and_secret_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="non-placeholder"):
        Settings(
            app_env="production",
            server_secret_key="replace_with_a_strong_32_plus_char_server_secret",
        )

    secret_file = tmp_path / "server_secret"
    secret_file.write_text("x" * 48 + "\n", encoding="utf-8")
    backup_file = tmp_path / "backup_passphrase"
    backup_file.write_text("very-strong-backup-passphrase\n", encoding="utf-8")

    prod_settings = Settings(
        app_env="production",
        debug=False,
        server_secret_key="placeholder",
        server_secret_key_file=str(secret_file),
        backup_passphrase_file=str(backup_file),
        trusted_hosts="vault.home.arpa,testserver",
    )
    assert prod_settings.server_secret_key == "x" * 48
    assert prod_settings.backup_passphrase == "very-strong-backup-passphrase"
    assert prod_settings.trusted_hosts == ["vault.home.arpa", "testserver"]


def test_trusted_host_middleware_blocks_spoofed_host_header(tmp_path: Path) -> None:
    db_file = tmp_path / "host_test.db"
    settings = Settings(
        app_env="production",
        debug=False,
        database_url=f"sqlite:///{db_file}",
        storage_local_path=str(tmp_path / "storage"),
        server_secret_key="a" * 48,
        trusted_hosts=["vault.home.arpa", "testserver"],
    )
    app = create_app(settings_override=settings)
    with TestClient(app) as client:
        ok_resp = client.get("/health", headers={"Host": "vault.home.arpa"})
        assert ok_resp.status_code == 200
        assert "Strict-Transport-Security" in ok_resp.headers

        bad_resp = client.get("/health", headers={"Host": "evil.attacker.example"})
        assert bad_resp.status_code == 400


def test_cf_connecting_ip_used_for_rate_limiting_behind_tunnel(tmp_path: Path) -> None:
    db_file = tmp_path / "cf_ip_test.db"
    settings = Settings(
        app_env="test",
        database_url=f"sqlite:///{db_file}",
        storage_local_path=str(tmp_path / "storage"),
        trust_proxy_headers=True,
        rate_limit_enabled=True,
        rate_limit_api_max_requests=2,
        rate_limit_api_window_seconds=60,
        trusted_hosts=["vault.example.com", "testserver"],
    )
    app = create_app(settings_override=settings)
    with TestClient(app) as client:
        # User A exhausts 2 requests under their CF-Connecting-IP
        assert (
            client.get(
                "/api/v1/info",
                headers={"Host": "vault.example.com", "CF-Connecting-IP": "198.51.100.10"},
            ).status_code
            == 200
        )
        assert (
            client.get(
                "/api/v1/info",
                headers={"Host": "vault.example.com", "CF-Connecting-IP": "198.51.100.10"},
            ).status_code
            == 200
        )
        assert (
            client.get(
                "/api/v1/info",
                headers={"Host": "vault.example.com", "CF-Connecting-IP": "198.51.100.10"},
            ).status_code
            == 429
        )
        # User B with a different CF-Connecting-IP stays unthrottled
        assert (
            client.get(
                "/api/v1/info",
                headers={"Host": "vault.example.com", "CF-Connecting-IP": "198.51.100.20"},
            ).status_code
            == 200
        )


def test_health_metrics_returns_non_sensitive_counts(
    client: TestClient, test_settings: Settings
) -> None:
    blob_dir = Path(test_settings.storage_local_path) / "ab"
    blob_dir.mkdir(parents=True, exist_ok=True)
    (blob_dir / ("a" * 32 + ".bin")).write_bytes(b"encrypted-ciphertext")

    response = client.get("/health/metrics")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["database"] == "connected"
    assert payload["phase"] == 10
    assert payload["storage_blob_count"] == 1
    assert payload["storage_total_bytes"] == len(b"encrypted-ciphertext")
    assert payload["uptime_seconds"] >= 0


def test_worker_cycle_prunes_stale_sessions_and_challenges(
    db_session: Session, test_settings: Settings
) -> None:
    user = User(
        email="worker-test@familyvault.local",
        full_name="Worker Test",
        password_hash=hash_password("StrongPass123!"),
    )
    db_session.add(user)
    db_session.flush()

    now = datetime.now(UTC)
    active_session = UserSession(
        user_id=user.id,
        token_hash="1" * 64,
        expires_at=now + timedelta(hours=12),
    )
    stale_session = UserSession(
        user_id=user.id,
        token_hash="2" * 64,
        expires_at=now - timedelta(days=10),
    )
    expired_challenge = MfaChallenge(
        user_id=user.id,
        token_hash="3" * 64,
        expires_at=now - timedelta(minutes=10),
    )
    consumed_challenge = MfaChallenge(
        user_id=user.id,
        token_hash="4" * 64,
        expires_at=now + timedelta(minutes=5),
        consumed_at=now - timedelta(minutes=1),
    )
    db_session.add_all([active_session, stale_session, expired_challenge, consumed_challenge])
    db_session.commit()

    result = run_worker_cycle(db_session, test_settings)
    assert result.users_checked == 1
    assert result.expired_sessions_pruned == 1
    assert result.expired_challenges_pruned == 2

    remaining_sessions = db_session.query(UserSession).all()
    assert len(remaining_sessions) == 1
    assert remaining_sessions[0].id == active_session.id


def test_backup_cli_create_verify_retention_and_restore(tmp_path: Path) -> None:
    storage_dir = tmp_path / "storage" / "0f"
    storage_dir.mkdir(parents=True)
    blob = storage_dir / ("0f" + "c" * 30 + ".bin")
    blob.write_bytes(b"FVENC01ciphertext-data")

    sqlite_db = tmp_path / "dev.db"
    sqlite_db.write_bytes(b"SQLite placeholder bytes")

    backups_dir = tmp_path / "backups"
    settings = Settings(
        app_env="test",
        database_url=f"sqlite:///{sqlite_db}",
        storage_local_path=str(tmp_path / "storage"),
        backup_output_dir=str(backups_dir),
    )

    # Create two older dummy archives to verify retention pruning (keep=2)
    backups_dir.mkdir(parents=True)
    old1 = backups_dir / "familyvault-20250101-000000Z.fvbkp"
    old2 = backups_dir / "familyvault-20250102-000000Z.fvbkp"
    old1.write_bytes(b"old1")
    old2.write_bytes(b"old2")
    os.utime(old1, (1000, 1000))
    os.utime(old2, (2000, 2000))

    archive_path, sha_path, pruned = create_backup_archive(
        settings=settings,
        output_dir=backups_dir,
        passphrase="StrongOffsiteBackupPassphrase123!",
        keep_count=2,
    )
    assert archive_path.exists()
    assert sha_path.exists()
    assert pruned == 1
    assert not old1.exists()

    entries = verify_backup_archive(
        archive_path=archive_path,
        passphrase="StrongOffsiteBackupPassphrase123!",
    )
    assert any("storage_data" in entry for entry in entries)
    assert any("familyvault_sqlite.db" in entry for entry in entries)

    # Tampering with .sha256 sidecar must fail verification
    sha_path.write_text(
        f"{hashlib.sha256(b'tampered').hexdigest()}  {archive_path.name}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="SHA-256"):
        verify_backup_archive(
            archive_path=archive_path,
            passphrase="StrongOffsiteBackupPassphrase123!",
        )

    restore_dir = tmp_path / "restored"
    restored = restore_encrypted_backup_bytes(
        encrypted_backup=archive_path.read_bytes(),
        passphrase="StrongOffsiteBackupPassphrase123!",
        destination_dir=restore_dir,
    )
    assert len(restored) >= 2
    restored_blob = (restore_dir / "storage_data" / "0f" / blob.name).read_bytes()
    assert restored_blob == b"FVENC01ciphertext-data"
