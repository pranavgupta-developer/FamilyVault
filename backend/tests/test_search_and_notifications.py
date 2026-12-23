"""Tests for metadata search, sorting, recently accessed, dashboard, and expiration alerts."""

import hashlib
import json
import uuid
from collections.abc import Callable
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings
from app.db.base import Base
from app.db.session import build_engine, get_db
from app.main import create_app
from tests.conftest import CsrfTestClient

STRONG_PASSWORD = "CorrectHorse99BatteryStaple"


def _wrapped_dek(suffix: str = "Owner") -> dict:
    return {
        "version": 1,
        "alg": "ECDH-P256-HKDF-SHA256-AES256GCM",
        "ephemeralPublicKeySpkiB64": f"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE{suffix}EphKey123456",
        "salt": "U2FsdEZvclRlc3RpbmdBZ2Fpbg==",
        "iv": "AAAAAAAAAAAAAAAA",
        "wrappedDek": f"V3JhcHBlZERFa3t7e3t7e3t7{suffix}MTIzNDU=",
        "recipientKeyVersion": 1,
    }


def _upload_doc(
    client: TestClient,
    family_id: str,
    *,
    title: str,
    category: str,
    tags: list[str],
    expiration_date: date | None,
) -> str:
    doc_id = str(uuid.uuid4())
    ct = b"FVENC01\x01\x01" + (b"\xaa" * 12) + b"ciphertext-body" + (b"\xbb" * 16)
    metadata = {
        "document_id": doc_id,
        "title": title,
        "category": category,
        "tags": tags,
        "mime_type": "application/pdf",
        "original_size_bytes": 512,
        "ciphertext_sha256": hashlib.sha256(ct).hexdigest(),
        "expiration_date": expiration_date.isoformat() if expiration_date else None,
        "wrapped_dek": _wrapped_dek("Owner"),
    }
    resp = client.post(
        f"/api/v1/families/{family_id}/documents",
        files={"file": ("doc.fvenc", ct, "application/octet-stream")},
        data={"metadata": json.dumps(metadata)},
    )
    assert resp.status_code == 201
    return doc_id


def test_search_filtering_sorting_recently_accessed_and_dashboard_isolation(
    make_client: Callable[[], TestClient],
) -> None:
    alice = make_client()
    bob = make_client()

    alice.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "full_name": "Alice", "password": STRONG_PASSWORD},
    )
    family_id = alice.post("/api/v1/families", json={"name": "Search Family"}).json()["id"]

    tok = alice.post(
        f"/api/v1/families/{family_id}/invitations",
        json={"email": "bob@example.com", "role": "member"},
    ).json()["invite_token"]
    bob_id = bob.post(
        "/api/v1/auth/register-invite",
        json={"token": tok, "full_name": "Bob", "password": STRONG_PASSWORD},
    ).json()["user_id"]

    today = date.today()
    private_doc_id = _upload_doc(
        alice,
        family_id,
        title="Alice Secret Passport",
        category="passport",
        tags=["gov", "travel"],
        expiration_date=today + timedelta(days=5),
    )
    shared_doc_id = _upload_doc(
        alice,
        family_id,
        title="Family Health Insurance",
        category="insurance_document",
        tags=["health"],
        expiration_date=today + timedelta(days=20),
    )
    bob_doc_id = _upload_doc(
        bob,
        family_id,
        title="Bob Driving Licence",
        category="driving_licence",
        tags=["gov"],
        expiration_date=today + timedelta(days=90),
    )

    # Share Family Health Insurance with Bob.
    share_resp = alice.post(
        f"/api/v1/families/{family_id}/documents/{shared_doc_id}/shares",
        json={
            "share_scope": "member",
            "recipients": [
                {
                    "recipient_user_id": bob_id,
                    "permission": "view",
                    "wrapped_dek": _wrapped_dek("Bob"),
                }
            ],
        },
    )
    assert share_resp.status_code == 201

    # Bob accesses shared doc via /view -> updates last_accessed_at.
    assert (
        bob.get(f"/api/v1/families/{family_id}/documents/{shared_doc_id}/view").status_code == 200
    )

    # Bob searches accessible docs: sees Bob's own doc + shared doc, never Alice's private doc.
    bob_all = bob.get(
        f"/api/v1/families/{family_id}/documents/search",
        params={"sort_by": "title", "sort_dir": "asc"},
    ).json()
    assert [d["id"] for d in bob_all] == [bob_doc_id, shared_doc_id]
    assert all(d["id"] != private_doc_id for d in bob_all)

    # Filter by owner_scope=shared & expiring_within_days=30.
    bob_shared = bob.get(
        f"/api/v1/families/{family_id}/documents/search",
        params={"owner_scope": "shared", "expiring_within_days": 30},
    ).json()
    assert [d["id"] for d in bob_shared] == [shared_doc_id]

    # Category summary for Bob counts only Bob's accessible docs.
    cat_summary = bob.get(f"/api/v1/families/{family_id}/documents/categories/summary").json()
    counts = {item["value"]: item["count"] for item in cat_summary}
    assert counts["passport"] == 0
    assert counts["insurance_document"] == 1
    assert counts["driving_licence"] == 1

    # Bob's dashboard reflects 1 owned, 1 shared, 1 upcoming expiration, 1 recently accessed.
    dash = bob.get("/api/v1/dashboard/summary").json()
    assert dash["total_owned_documents"] == 1
    assert dash["total_shared_with_me"] == 1
    assert dash["upcoming_expirations_count"] == 1
    assert [d["id"] for d in dash["recently_accessed"]] == [shared_doc_id]


def test_expiration_notifications_idempotency_isolation_and_privacy_preserving_email(
    tmp_path: Path,
) -> None:
    settings = Settings(
        app_env="test",
        database_url=f"sqlite:///{tmp_path / 'notif.db'}",
        storage_local_path=str(tmp_path / "storage"),
        expiration_reminder_days=30,
        smtp_enabled=True,
        smtp_host="smtp.example.local",
        smtp_port=587,
        smtp_use_tls=True,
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

    with (
        CsrfTestClient(app) as alice,
        CsrfTestClient(app) as bob,
        patch("app.modules.notifications.email.smtplib.SMTP") as mock_smtp,
    ):
        smtp_instance = MagicMock()
        mock_smtp.return_value.__enter__.return_value = smtp_instance

        alice.post(
            "/api/v1/auth/register",
            json={
                "email": "alice@example.com",
                "full_name": "Alice",
                "password": STRONG_PASSWORD,
            },
        )
        bob.post(
            "/api/v1/auth/register",
            json={"email": "bob@example.com", "full_name": "Bob", "password": STRONG_PASSWORD},
        )
        family_id = alice.post("/api/v1/families", json={"name": "Alert Family"}).json()["id"]

        today = date.today()
        secret_title = "Confidential Medical Record XYZ"
        _upload_doc(
            alice,
            family_id,
            title=secret_title,
            category="medical_record",
            tags=["medical"],
            expiration_date=today + timedelta(days=3),
        )
        _upload_doc(
            alice,
            family_id,
            title="Expired Vehicle Policy",
            category="vehicle_document",
            tags=[],
            expiration_date=today - timedelta(days=2),
        )

        check1 = alice.post("/api/v1/notifications/check-expirations")
        assert check1.status_code == 200
        assert check1.json()["generated_count"] == 2
        assert check1.json()["emailed_count"] == 2
        assert check1.json()["unread_count"] == 2

        # Verify SMTP email was sent WITHOUT leaking the document title!
        assert smtp_instance.send_message.call_count == 1
        sent_msg = smtp_instance.send_message.call_args[0][0]
        email_body = sent_msg.get_content()
        assert "2 new document expiration reminder(s)" in email_body
        assert secret_title not in email_body
        assert "Expired Vehicle Policy" not in email_body

        # Second check is idempotent (no duplicate reminders).
        check2 = alice.post("/api/v1/notifications/check-expirations")
        assert check2.json()["generated_count"] == 0

        # Bob has zero notifications and cannot mark Alice's notification as read.
        alice_notifs = alice.get("/api/v1/notifications").json()
        assert alice_notifs["unread_count"] == 2
        first_id = alice_notifs["items"][0]["id"]

        assert bob.get("/api/v1/notifications").json()["items"] == []
        assert bob.patch(f"/api/v1/notifications/{first_id}/read").status_code == 404

        # Alice marks one read, then all read.
        assert alice.patch(f"/api/v1/notifications/{first_id}/read").json()["is_read"] is True
        assert alice.get("/api/v1/notifications").json()["unread_count"] == 1
        assert alice.post("/api/v1/notifications/mark-all-read").json()["marked_read"] == 1
        assert alice.get("/api/v1/notifications").json()["unread_count"] == 0

    engine.dispose()
