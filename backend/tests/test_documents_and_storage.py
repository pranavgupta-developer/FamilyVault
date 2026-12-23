"""Tests for encrypted uploads/downloads, storage integrity, quotas, and owner isolation."""

import hashlib
import json
import uuid
from collections.abc import Callable
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db.base import Base
from app.db.session import build_engine, get_db
from app.main import create_app
from app.modules.documents.models import Document
from tests.conftest import CsrfTestClient

STRONG_PASSWORD = "CorrectHorse99BatteryStaple"


def _make_fake_fvenc01_payload(body: bytes = b"encrypted-ciphertext-and-gcm-tag-payload") -> bytes:
    """Build a syntactically valid FVENC01 v1 AES-GCM binary envelope for backend storage tests."""
    header = b"FVENC01\x01\x01" + (b"\xaa" * 12)
    # Append at least 16 tag bytes + ciphertext payload
    return header + body + (b"\xbb" * 16)


def _upload_metadata(doc_id: str, ciphertext: bytes, **overrides: object) -> str:
    payload: dict[str, object] = {
        "document_id": doc_id,
        "title": "Alice Passport 2026",
        "category": "passport",
        "tags": ["ID", "Travel", "travel"],
        "mime_type": "application/pdf",
        "original_size_bytes": 1024,
        "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
        "expiration_date": "2030-05-01",
        "wrapped_dek": {
            "version": 1,
            "alg": "ECDH-P256-HKDF-SHA256-AES256GCM",
            "ephemeralPublicKeySpkiB64": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFakeEphemeralKey123",
            "salt": "U2FsdEZvclRlc3RpbmdBZ2Fpbg==",
            "iv": "AAAAAAAAAAAAAAAA",
            "wrappedDek": "V3JhcHBlZERFa1BheWxvYWRGb3JUZXN0aW5nMTIzNDU=",
            "recipientKeyVersion": 1,
        },
    }
    payload.update(overrides)
    return json.dumps(payload)


def _register_and_create_family(client: TestClient, email: str, name: str) -> str:
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": name, "password": STRONG_PASSWORD},
    )
    assert reg.status_code == 201
    fam = client.post("/api/v1/families", json={"name": f"{name} Family"})
    assert fam.status_code == 201
    return fam.json()["id"]


def test_encrypted_upload_download_metadata_soft_delete_and_restore(
    make_client: Callable[[], TestClient],
    test_settings: Settings,
    db_session: Session,
) -> None:
    alice = make_client()
    family_id = _register_and_create_family(alice, "alice@example.com", "Alice")

    cats = alice.get("/api/v1/documents/categories")
    assert cats.status_code == 200
    assert any(c["value"] == "aadhaar_card" for c in cats.json())

    doc_id = str(uuid.uuid4())
    encrypted_bytes = _make_fake_fvenc01_payload(b"secret-ciphertext-bytes")
    hmac_fingerprint = "a1" * 32
    upload = alice.post(
        f"/api/v1/families/{family_id}/documents",
        files={"file": ("passport.pdf", encrypted_bytes, "application/octet-stream")},
        data={
            "metadata": _upload_metadata(
                doc_id, encrypted_bytes, plaintext_fingerprint=hmac_fingerprint
            )
        },
    )
    assert upload.status_code == 201
    body = upload.json()
    assert body["id"] == doc_id
    assert body["tags"] == ["id", "travel"]
    assert body["ciphertext_size_bytes"] == len(encrypted_bytes)
    assert body["plaintext_fingerprint"] == hmac_fingerprint

    # Stored file uses randomized UUID .bin name, never original filename.
    doc_row = db_session.get(Document, uuid.UUID(doc_id))
    assert doc_row is not None
    assert "passport" not in doc_row.storage_object_key
    assert doc_row.storage_object_key.endswith(".bin")
    stored_path = (
        Path(test_settings.storage_local_path)
        / doc_row.storage_object_key[:2]
        / doc_row.storage_object_key
    )
    assert stored_path.read_bytes() == encrypted_bytes

    # Detail endpoint returns owner's wrapped DEK; download returns ciphertext + SHA-256 header.
    detail = alice.get(f"/api/v1/families/{family_id}/documents/{doc_id}")
    assert detail.status_code == 200
    assert detail.json()["wrapped_dek"]["recipientKeyVersion"] == 1

    download = alice.get(f"/api/v1/families/{family_id}/documents/{doc_id}/download")
    assert download.status_code == 200
    assert download.content == encrypted_bytes
    assert download.headers["X-Ciphertext-SHA256"] == body["ciphertext_sha256"]

    # Update metadata (rename + tags).
    patched = alice.patch(
        f"/api/v1/families/{family_id}/documents/{doc_id}",
        json={"title": "Updated Passport Scan", "tags": ["passport", "urgent"]},
    )
    assert patched.status_code == 200
    assert patched.json()["title"] == "Updated Passport Scan"
    assert patched.json()["tags"] == ["passport", "urgent"]

    # Filter & search.
    listed = alice.get(
        f"/api/v1/families/{family_id}/documents",
        params={"category": "passport", "tag": "urgent", "q": "Updated"},
    )
    assert len(listed.json()) == 1

    # Soft delete moves to Trash and blocks download until restored.
    soft_del = alice.delete(f"/api/v1/families/{family_id}/documents/{doc_id}")
    assert soft_del.status_code == 200
    assert soft_del.json()["deleted_at"] is not None
    assert alice.get(f"/api/v1/families/{family_id}/documents").json() == []
    assert (
        len(
            alice.get(
                f"/api/v1/families/{family_id}/documents", params={"include_deleted": True}
            ).json()
        )
        == 1
    )
    assert alice.get(f"/api/v1/families/{family_id}/documents/{doc_id}/download").status_code == 409

    # Restore makes it active and downloadable again.
    restored = alice.post(f"/api/v1/families/{family_id}/documents/{doc_id}/restore")
    assert restored.status_code == 200
    assert restored.json()["deleted_at"] is None
    assert alice.get(f"/api/v1/families/{family_id}/documents/{doc_id}/download").status_code == 200

    # Permanent delete removes DB record and disk blob.
    purged = alice.delete(f"/api/v1/families/{family_id}/documents/{doc_id}/permanent")
    assert purged.status_code == 204
    assert not stored_path.exists()
    assert alice.get(f"/api/v1/families/{family_id}/documents/{doc_id}").status_code == 404


def test_rejects_plaintext_uploads_bad_checksums_and_disk_tampering(
    make_client: Callable[[], TestClient],
    test_settings: Settings,
    db_session: Session,
) -> None:
    alice = make_client()
    family_id = _register_and_create_family(alice, "alice@example.com", "Alice")

    # Plaintext PDF upload is strictly rejected.
    plaintext_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n" + b"0" * 40
    bad_pdf = alice.post(
        f"/api/v1/families/{family_id}/documents",
        files={"file": ("plain.pdf", plaintext_pdf, "application/pdf")},
        data={"metadata": _upload_metadata(str(uuid.uuid4()), plaintext_pdf)},
    )
    assert bad_pdf.status_code == 400
    assert bad_pdf.json()["error"]["code"] == "plaintext_or_invalid_envelope_rejected"

    # Unsupported MIME type is rejected.
    valid_ct = _make_fake_fvenc01_payload()
    bad_mime = alice.post(
        f"/api/v1/families/{family_id}/documents",
        files={"file": ("evil.exe", valid_ct, "application/octet-stream")},
        data={
            "metadata": _upload_metadata(
                str(uuid.uuid4()), valid_ct, mime_type="application/x-msdownload"
            )
        },
    )
    assert bad_mime.status_code == 422

    # Checksum mismatch is rejected.
    wrong_hash = "0" * 64
    bad_sha = alice.post(
        f"/api/v1/families/{family_id}/documents",
        files={"file": ("doc.fvenc", valid_ct, "application/octet-stream")},
        data={
            "metadata": _upload_metadata(
                str(uuid.uuid4()), valid_ct, ciphertext_sha256=wrong_hash
            )
        },
    )
    assert bad_sha.status_code == 400
    assert bad_sha.json()["error"]["code"] == "checksum_mismatch"

    # Disk tampering is detected on download.
    doc_id = str(uuid.uuid4())
    ok = alice.post(
        f"/api/v1/families/{family_id}/documents",
        files={"file": ("doc.fvenc", valid_ct, "application/octet-stream")},
        data={"metadata": _upload_metadata(doc_id, valid_ct)},
    )
    assert ok.status_code == 201
    doc_row = db_session.get(Document, uuid.UUID(doc_id))
    assert doc_row is not None
    stored_path = (
        Path(test_settings.storage_local_path)
        / doc_row.storage_object_key[:2]
        / doc_row.storage_object_key
    )
    stored_path.write_bytes(b"corrupted-disk-bytes")

    tampered_dl = alice.get(f"/api/v1/families/{family_id}/documents/{doc_id}/download")
    assert tampered_dl.status_code == 500
    assert tampered_dl.json()["error"]["code"] == "storage_integrity_error"


def test_owner_only_isolation_viewer_restriction_and_cross_family_isolation(
    make_client: Callable[[], TestClient],
) -> None:
    alice = make_client()
    member_bob = make_client()
    second_admin_dave = make_client()
    viewer_eve = make_client()
    outsider = make_client()

    family_id = _register_and_create_family(alice, "alice@example.com", "Alice")
    _register_and_create_family(outsider, "outsider@example.com", "Outsider")

    for client, email, role, name in [
        (member_bob, "bob@example.com", "member", "Bob"),
        (second_admin_dave, "dave@example.com", "admin", "Dave"),
        (viewer_eve, "eve@example.com", "viewer", "Eve"),
    ]:
        tok = alice.post(
            f"/api/v1/families/{family_id}/invitations",
            json={"email": email, "role": role},
        ).json()["invite_token"]
        assert (
            client.post(
                "/api/v1/auth/register-invite",
                json={"token": tok, "full_name": name, "password": STRONG_PASSWORD},
            ).status_code
            == 201
        )

    # Viewer cannot upload documents.
    ct = _make_fake_fvenc01_payload()
    viewer_upload = viewer_eve.post(
        f"/api/v1/families/{family_id}/documents",
        files={"file": ("doc.fvenc", ct, "application/octet-stream")},
        data={"metadata": _upload_metadata(str(uuid.uuid4()), ct)},
    )
    assert viewer_upload.status_code == 403

    # Member Bob uploads a private document.
    bob_doc_id = str(uuid.uuid4())
    bob_upload = member_bob.post(
        f"/api/v1/families/{family_id}/documents",
        files={"file": ("bob.fvenc", ct, "application/octet-stream")},
        data={"metadata": _upload_metadata(bob_doc_id, ct, title="Bob Private PAN")},
    )
    assert bob_upload.status_code == 201

    # Even family admins (Alice and Dave) and outsiders cannot see or access Bob's private doc.
    for other in (alice, second_admin_dave, viewer_eve):
        assert other.get(f"/api/v1/families/{family_id}/documents").json() == []
        assert other.get(f"/api/v1/families/{family_id}/documents/{bob_doc_id}").status_code == 403
        assert (
            other.get(f"/api/v1/families/{family_id}/documents/{bob_doc_id}/download").status_code
            == 403
        )
        assert (
            other.delete(f"/api/v1/families/{family_id}/documents/{bob_doc_id}").status_code == 403
        )

    assert outsider.get(f"/api/v1/families/{family_id}/documents").status_code == 403
    assert outsider.get(f"/api/v1/families/{family_id}/documents/{bob_doc_id}").status_code == 403


def test_storage_quota_enforcement_and_purge_recovery(tmp_path: Path) -> None:
    settings = Settings(
        app_env="test",
        database_url=f"sqlite:///{tmp_path / 'quota.db'}",
        storage_local_path=str(tmp_path / "storage"),
        max_upload_size_bytes=2048,
        default_user_storage_quota_bytes=1200,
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

    with CsrfTestClient(app) as client:
        family_id = _register_and_create_family(client, "quota@example.com", "QuotaUser")
        doc1_id = str(uuid.uuid4())
        payload_800 = _make_fake_fvenc01_payload(b"x" * (800 - 37))
        assert len(payload_800) == 800

        r1 = client.post(
            f"/api/v1/families/{family_id}/documents",
            files={"file": ("d1.fvenc", payload_800, "application/octet-stream")},
            data={"metadata": _upload_metadata(doc1_id, payload_800)},
        )
        assert r1.status_code == 201

        quota = client.get(f"/api/v1/families/{family_id}/documents/quota").json()
        assert quota == {
            "used_bytes": 800,
            "quota_bytes": 1200,
            "active_count": 1,
            "deleted_count": 0,
        }

        # Second 800-byte upload exceeds 1200-byte quota.
        r2 = client.post(
            f"/api/v1/families/{family_id}/documents",
            files={"file": ("d2.fvenc", payload_800, "application/octet-stream")},
            data={"metadata": _upload_metadata(str(uuid.uuid4()), payload_800)},
        )
        assert r2.status_code == 413
        assert r2.json()["error"]["code"] == "storage_quota_exceeded"

        # Soft-deleting still counts against quota until permanently purged.
        assert client.delete(f"/api/v1/families/{family_id}/documents/{doc1_id}").status_code == 200
        r2_trash = client.post(
            f"/api/v1/families/{family_id}/documents",
            files={"file": ("d2.fvenc", payload_800, "application/octet-stream")},
            data={"metadata": _upload_metadata(str(uuid.uuid4()), payload_800)},
        )
        assert r2_trash.status_code == 413

        # Permanent delete frees space.
        assert (
            client.delete(
                f"/api/v1/families/{family_id}/documents/{doc1_id}/permanent"
            ).status_code
            == 204
        )
        r3 = client.post(
            f"/api/v1/families/{family_id}/documents",
            files={"file": ("d2.fvenc", payload_800, "application/octet-stream")},
            data={"metadata": _upload_metadata(str(uuid.uuid4()), payload_800)},
        )
        assert r3.status_code == 201

    engine.dispose()
