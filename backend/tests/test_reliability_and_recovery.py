"""Tests for Phase 9 GFS retention, storage failure healing, and full disaster recovery."""

import hashlib
import json
import shutil
import uuid
from collections.abc import Generator
from pathlib import Path

from fastapi import FastAPI
from sqlalchemy.orm import Session, sessionmaker

from app.cli import create_backup_archive, verify_backup_archive
from app.core.config import Settings
from app.db.base import Base
from app.db.session import build_engine, get_db
from app.main import create_app
from app.modules.documents.models import Document
from app.modules.storage.recovery import (
    apply_gfs_retention,
    heal_storage_from_backup,
    reconcile_storage_and_database,
    restore_full_system,
)
from tests.conftest import CsrfTestClient


def _fake_fvenc01(payload: bytes) -> bytes:
    return b"FVENC01\x01\x01" + (b"\x11" * 12) + payload + (b"\x22" * 16)


def _build_local_app(db_path: Path, storage_path: Path) -> tuple[Settings, FastAPI, sessionmaker]:
    settings = Settings(
        app_env="test",
        database_url=f"sqlite:///{db_path}",
        storage_local_path=str(storage_path),
        rate_limit_enabled=False,
    )
    engine = build_engine(settings.database_url)
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    app = create_app(settings_override=settings)

    def override_get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    return settings, app, session_factory


def test_gfs_retention_preserves_daily_weekly_and_monthly_tiers(tmp_path: Path) -> None:
    backups_dir = tmp_path / "gfs_backups"
    backups_dir.mkdir(parents=True)

    # Create archives spanning multiple days, ISO weeks, and months
    timestamps = [
        "20261222-020000Z",  # daily 1 (week 52, Dec)
        "20261221-020000Z",  # daily 2 (week 52, Dec)
        "20261220-020000Z",  # week 51, Dec
        "20261213-020000Z",  # week 50, Dec
        "20261125-020000Z",  # Nov (monthly keep)
        "20261020-020000Z",  # Oct (monthly keep)
        "20261005-020000Z",  # older Oct duplicate -> pruned
    ]
    for ts in timestamps:
        archive = backups_dir / f"familyvault-{ts}.fvbkp"
        sha = backups_dir / f"familyvault-{ts}.fvbkp.sha256"
        archive.write_bytes(b"archive")
        sha.write_text("0" * 64 + f"  {archive.name}\n", encoding="utf-8")

    pruned = apply_gfs_retention(
        backups_dir,
        daily_keep=2,
        weekly_keep=3,
        monthly_keep=3,
    )
    pruned_names = {p.name for p in pruned}
    assert "familyvault-20261005-020000Z.fvbkp" in pruned_names
    assert not (backups_dir / "familyvault-20261005-020000Z.fvbkp.sha256").exists()
    assert (backups_dir / "familyvault-20261125-020000Z.fvbkp").exists()
    assert (backups_dir / "familyvault-20261020-020000Z.fvbkp").exists()
    assert (backups_dir / "familyvault-20261222-020000Z.fvbkp").exists()


def test_storage_reconciliation_and_healing_from_encrypted_backup(tmp_path: Path) -> None:
    db_path = tmp_path / "vault.db"
    storage_dir = tmp_path / "storage"
    backups_dir = tmp_path / "backups"
    settings, app, session_factory = _build_local_app(db_path, storage_dir)
    passphrase = "RecoveryTestPassphrase#2026"

    with CsrfTestClient(app) as client:
        assert client.post(
            "/api/v1/auth/register",
            json={
                "email": "heal@example.com",
                "full_name": "Heal User",
                "password": "CorrectHorse99BatteryStaple",
            },
        ).status_code == 201
        fam = client.post("/api/v1/families", json={"name": "Heal Family"})
        assert fam.status_code == 201
        family_id = fam.json()["id"]

        keys = []
        for idx in range(2):
            doc_id = str(uuid.uuid4())
            ct = _fake_fvenc01(f"document-payload-{idx}".encode())
            meta = json.dumps(
                {
                    "document_id": doc_id,
                    "title": f"Doc {idx}",
                    "category": "passport",
                    "tags": ["backup"],
                    "mime_type": "application/pdf",
                    "original_size_bytes": 512,
                    "ciphertext_sha256": hashlib.sha256(ct).hexdigest(),
                    "wrapped_dek": {
                        "version": 1,
                        "alg": "ECDH-P256-HKDF-SHA256-AES256GCM",
                        "ephemeralPublicKeySpkiB64": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFakeKey",
                        "salt": "U2FsdEZvclRlc3RpbmdBZ2Fpbg==",
                        "iv": "AAAAAAAAAAAAAAAA",
                        "wrappedDek": "V3JhcHBlZERFa1BheWxvYWRGb3JUZXN0aW5nMTIzNDU=",
                        "recipientKeyVersion": 1,
                    },
                }
            )
            up = client.post(
                f"/api/v1/families/{family_id}/documents",
                files={"file": (f"doc{idx}.pdf", ct, "application/octet-stream")},
                data={"metadata": meta},
            )
            assert up.status_code == 201
            keys.append(doc_id)

    archive_path, _, _ = create_backup_archive(
        settings=settings,
        output_dir=backups_dir,
        passphrase=passphrase,
        daily_keep=7,
    )

    with session_factory() as db:
        docs = db.query(Document).order_by(Document.title.asc()).all()
        assert len(docs) == 2
        blob0 = storage_dir / docs[0].storage_object_key[:2] / docs[0].storage_object_key
        blob1 = storage_dir / docs[1].storage_object_key[:2] / docs[1].storage_object_key
        # Simulate disk failure (missing blob0) + ransomware bit-flip (corrupted blob1) + orphan
        blob0.unlink()
        blob1.write_bytes(b"RANSOMWARE_ENCRYPTED_GARBAGE")
        orphan_dir = storage_dir / "ff"
        orphan_dir.mkdir(parents=True, exist_ok=True)
        (orphan_dir / ("f" * 32 + ".bin")).write_bytes(b"orphan")

        broken_report = reconcile_storage_and_database(db, storage_dir)
        assert not broken_report.is_healthy
        assert len(broken_report.missing_blobs) == 1
        assert len(broken_report.corrupted_blobs) == 1
        assert len(broken_report.orphaned_blobs) == 1

        heal_result = heal_storage_from_backup(
            db=db,
            storage_root=storage_dir,
            archive_path=archive_path,
            passphrase=passphrase,
        )
        assert len(heal_result.restored_keys) == 2
        assert heal_result.unrecoverable_keys == []

        healed_report = reconcile_storage_and_database(db, storage_dir)
        assert healed_report.is_healthy
        assert healed_report.healthy_blobs == 2


def test_actual_end_to_end_catastrophic_disaster_recovery_and_api_download(
    tmp_path: Path,
) -> None:
    """
    Actual restoration test:
    1. Upload encrypted document to live DB + object storage
    2. Create + verify FVBKP01 backup archive (with manifest.json + DB snapshot)
    3. Destroy original DB & storage completely
    4. Restore onto brand-new DB + storage path via restore_full_system
    5. Boot a new FastAPI instance, authenticate, and download identical ciphertext
    """
    src_db = tmp_path / "live" / "familyvault.db"
    src_storage = tmp_path / "live" / "storage"
    backups_dir = tmp_path / "offsite_backups"
    src_db.parent.mkdir(parents=True)

    settings, src_app, _ = _build_local_app(src_db, src_storage)
    passphrase = "OffsiteDisasterRecoveryKey#2026"
    doc_id = str(uuid.uuid4())
    original_ciphertext = _fake_fvenc01(b"critical-family-passport-ciphertext")
    expected_sha256 = hashlib.sha256(original_ciphertext).hexdigest()

    with CsrfTestClient(src_app) as alice:
        assert alice.post(
            "/api/v1/auth/register",
            json={
                "email": "survivor@example.com",
                "full_name": "Survivor User",
                "password": "CorrectHorse99BatteryStaple",
            },
        ).status_code == 201
        fam_resp = alice.post("/api/v1/families", json={"name": "Survivor Family"})
        assert fam_resp.status_code == 201
        family_id = fam_resp.json()["id"]

        meta = json.dumps(
            {
                "document_id": doc_id,
                "title": "Recovered Family Passport",
                "category": "passport",
                "tags": ["vital"],
                "mime_type": "application/pdf",
                "original_size_bytes": 2048,
                "ciphertext_sha256": expected_sha256,
                "wrapped_dek": {
                    "version": 1,
                    "alg": "ECDH-P256-HKDF-SHA256-AES256GCM",
                    "ephemeralPublicKeySpkiB64": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFakeKey",
                    "salt": "U2FsdEZvclRlc3RpbmdBZ2Fpbg==",
                    "iv": "AAAAAAAAAAAAAAAA",
                    "wrappedDek": "V3JhcHBlZERFa1BheWxvYWRGb3JUZXN0aW5nMTIzNDU=",
                    "recipientKeyVersion": 1,
                },
            }
        )
        up = alice.post(
            f"/api/v1/families/{family_id}/documents",
            files={"file": ("passport.pdf", original_ciphertext, "application/octet-stream")},
            data={"metadata": meta},
        )
        assert up.status_code == 201

    archive_path, _, _ = create_backup_archive(
        settings=settings,
        output_dir=backups_dir,
        passphrase=passphrase,
        daily_keep=7,
    )
    entries = verify_backup_archive(archive_path=archive_path, passphrase=passphrase)
    assert "manifest.json" in entries

    # Simulate total server destruction
    shutil.rmtree(tmp_path / "live")
    assert not src_db.exists()
    assert not src_storage.exists()

    # Restore onto brand-new replacement paths
    target_db = tmp_path / "recovered_server" / "familyvault_restored.db"
    target_storage = tmp_path / "recovered_server" / "storage"
    restore_result = restore_full_system(
        archive_path=archive_path,
        passphrase=passphrase,
        target_database_url=f"sqlite:///{target_db}",
        target_storage_dir=target_storage,
        verify_blobs=True,
    )
    assert restore_result.database_restored
    assert restore_result.restored_blobs == 1
    assert restore_result.storage_health is not None
    assert restore_result.storage_health.is_healthy

    # Boot fresh FastAPI instance pointing exclusively to restored DB + storage
    _, recovered_app, _ = _build_local_app(target_db, target_storage)
    with CsrfTestClient(recovered_app) as recovered_client:
        login = recovered_client.post(
            "/api/v1/auth/login",
            json={"email": "survivor@example.com", "password": "CorrectHorse99BatteryStaple"},
        )
        assert login.status_code == 200

        dl = recovered_client.get(
            f"/api/v1/families/{family_id}/documents/{doc_id}/download"
        )
        assert dl.status_code == 200
        assert dl.content == original_ciphertext
        assert hashlib.sha256(dl.content).hexdigest() == expected_sha256
