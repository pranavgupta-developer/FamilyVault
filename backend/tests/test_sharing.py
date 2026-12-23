"""Tests for private/selected/family sharing, permissions, expiration, and revocation."""

import hashlib
import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.documents.models import DocumentKeyWrap
from app.modules.sharing.models import DocumentShare

STRONG_PASSWORD = "CorrectHorse99BatteryStaple"


def _wrapped_dek(key_version: int = 1, suffix: str = "Owner") -> dict:
    return {
        "version": 1,
        "alg": "ECDH-P256-HKDF-SHA256-AES256GCM",
        "ephemeralPublicKeySpkiB64": f"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE{suffix}EphKey123456",
        "salt": "U2FsdEZvclRlc3RpbmdBZ2Fpbg==",
        "iv": "AAAAAAAAAAAAAAAA",
        "wrappedDek": f"V3JhcHBlZERFa3t7e3t7e3t7{suffix}MTIzNDU=",
        "recipientKeyVersion": key_version,
    }


def _upload_sample_doc(client: TestClient, family_id: str, title: str = "Shared Doc") -> str:
    doc_id = str(uuid.uuid4())
    ciphertext = b"FVENC01\x01\x01" + (b"\xaa" * 12) + b"ciphertext-body" + (b"\xbb" * 16)
    metadata = {
        "document_id": doc_id,
        "title": title,
        "category": "insurance_document",
        "tags": ["family"],
        "mime_type": "application/pdf",
        "original_size_bytes": 512,
        "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
        "expiration_date": None,
        "wrapped_dek": _wrapped_dek(1, "Owner"),
    }
    resp = client.post(
        f"/api/v1/families/{family_id}/documents",
        files={"file": ("doc.fvenc", ciphertext, "application/octet-stream")},
        data={"metadata": json.dumps(metadata)},
    )
    assert resp.status_code == 201
    return doc_id


def _register_and_join(
    admin: TestClient,
    member: TestClient,
    family_id: str,
    email: str,
    name: str,
    role: str = "member",
) -> str:
    tok = admin.post(
        f"/api/v1/families/{family_id}/invitations",
        json={"email": email, "role": role},
    ).json()["invite_token"]
    reg = member.post(
        "/api/v1/auth/register-invite",
        json={"token": tok, "full_name": name, "password": STRONG_PASSWORD},
    )
    assert reg.status_code == 201
    return reg.json()["user_id"]


def test_two_account_selected_sharing_view_vs_download_and_revocation(
    make_client: Callable[[], TestClient],
    db_session: Session,
) -> None:
    alice = make_client()
    bob = make_client()
    outsider = make_client()

    alice_id = alice.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "full_name": "Alice", "password": STRONG_PASSWORD},
    ).json()["user_id"]
    family_id = alice.post("/api/v1/families", json={"name": "Shared Family"}).json()["id"]
    bob_id = _register_and_join(alice, bob, family_id, "bob@example.com", "Bob", "member")

    outsider.post(
        "/api/v1/auth/register",
        json={"email": "out@example.com", "full_name": "Outsider", "password": STRONG_PASSWORD},
    )
    outsider_id = outsider.get("/api/v1/users/me").json()["user"]["id"]

    # Family public-keys batch endpoint enforces family membership.
    assert outsider.get(f"/api/v1/families/{family_id}/public-keys").status_code == 403
    pub_keys = alice.get(f"/api/v1/families/{family_id}/public-keys")
    assert pub_keys.status_code == 200
    assert {p["user_id"] for p in pub_keys.json()} == {alice_id, bob_id}

    # Upload private doc; Bob initially has zero access.
    doc_id = _upload_sample_doc(alice, family_id, "Health Policy")
    assert bob.get(f"/api/v1/families/{family_id}/documents/{doc_id}").status_code == 403
    assert bob.get("/api/v1/shared-with-me").json() == []

    # Sharing with outsider is rejected.
    bad_share = alice.post(
        f"/api/v1/families/{family_id}/documents/{doc_id}/shares",
        json={
            "share_scope": "member",
            "recipients": [
                {
                    "recipient_user_id": outsider_id,
                    "permission": "view",
                    "wrapped_dek": _wrapped_dek(1, "Out"),
                }
            ],
        },
    )
    assert bad_share.status_code == 400
    assert bad_share.json()["error"]["code"] == "recipient_not_in_family"

    # Alice shares with Bob (view-only).
    share_resp = alice.post(
        f"/api/v1/families/{family_id}/documents/{doc_id}/shares",
        json={
            "share_scope": "member",
            "recipients": [
                {
                    "recipient_user_id": bob_id,
                    "permission": "view",
                    "wrapped_dek": _wrapped_dek(1, "Bob"),
                }
            ],
        },
    )
    assert share_resp.status_code == 201
    share_id = share_resp.json()[0]["id"]
    assert share_resp.json()[0]["permission"] == "view"

    # Bob sees it in /shared-with-me, can fetch detail & /view, but CANNOT /download or mutate.
    shared_list = bob.get("/api/v1/shared-with-me").json()
    assert len(shared_list) == 1
    assert shared_list[0]["document_id"] == doc_id
    assert shared_list[0]["permission"] == "view"

    detail = bob.get(f"/api/v1/families/{family_id}/documents/{doc_id}")
    assert detail.status_code == 200
    assert detail.json()["my_permission"] == "view"
    assert "Bob" in detail.json()["wrapped_dek"]["wrappedDek"]

    assert bob.get(f"/api/v1/families/{family_id}/documents/{doc_id}/view").status_code == 200
    dl_blocked = bob.get(f"/api/v1/families/{family_id}/documents/{doc_id}/download")
    assert dl_blocked.status_code == 403
    assert dl_blocked.json()["error"]["code"] == "download_permission_required"

    # Bob cannot update metadata, manage shares, or delete Alice's document.
    assert (
        bob.patch(
            f"/api/v1/families/{family_id}/documents/{doc_id}", json={"title": "Hijacked"}
        ).status_code
        == 403
    )
    assert (
        bob.get(f"/api/v1/families/{family_id}/documents/{doc_id}/shares").status_code == 403
    )
    assert bob.delete(f"/api/v1/families/{family_id}/documents/{doc_id}").status_code == 403

    # Alice upgrades Bob's permission to download.
    upgraded = alice.patch(
        f"/api/v1/families/{family_id}/documents/{doc_id}/shares/{share_id}",
        json={"permission": "download"},
    )
    assert upgraded.status_code == 200
    assert upgraded.json()["permission"] == "download"
    assert bob.get(f"/api/v1/families/{family_id}/documents/{doc_id}/download").status_code == 200

    # Alice revokes Bob's share -> Bob loses access AND his DocumentKeyWrap is deleted.
    assert (
        alice.delete(f"/api/v1/families/{family_id}/documents/{doc_id}/shares/{share_id}").status_code
        == 204
    )
    assert bob.get(f"/api/v1/families/{family_id}/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/v1/families/{family_id}/documents/{doc_id}/view").status_code == 403
    assert bob.get("/api/v1/shared-with-me").json() == []
    bob_wrap = db_session.scalar(
        select(DocumentKeyWrap).where(
            DocumentKeyWrap.document_id == uuid.UUID(doc_id),
            DocumentKeyWrap.user_id == uuid.UUID(bob_id),
        )
    )
    assert bob_wrap is None


def test_family_wide_sharing_make_private_expiration_and_member_removal(
    make_client: Callable[[], TestClient],
    db_session: Session,
) -> None:
    alice = make_client()
    bob = make_client()
    charlie = make_client()

    alice.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "full_name": "Alice", "password": STRONG_PASSWORD},
    )
    family_id = alice.post("/api/v1/families", json={"name": "Gupta Family"}).json()["id"]
    bob_id = _register_and_join(alice, bob, family_id, "bob@example.com", "Bob", "member")
    charlie_id = _register_and_join(
        alice, charlie, family_id, "charlie@example.com", "Charlie", "viewer"
    )

    doc_id = _upload_sample_doc(alice, family_id, "Property Deed")

    # Past expiration is rejected.
    past_iso = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    bad_exp = alice.post(
        f"/api/v1/families/{family_id}/documents/{doc_id}/shares",
        json={
            "share_scope": "family",
            "recipients": [
                {
                    "recipient_user_id": bob_id,
                    "permission": "view",
                    "expires_at": past_iso,
                    "wrapped_dek": _wrapped_dek(1, "Bob"),
                }
            ],
        },
    )
    assert bad_exp.status_code == 422

    # Family-wide share with Bob and Charlie.
    future_iso = (datetime.now(UTC) + timedelta(days=7)).isoformat()
    fam_share = alice.post(
        f"/api/v1/families/{family_id}/documents/{doc_id}/shares",
        json={
            "share_scope": "family",
            "recipients": [
                {
                    "recipient_user_id": bob_id,
                    "permission": "download",
                    "expires_at": future_iso,
                    "wrapped_dek": _wrapped_dek(1, "Bob"),
                },
                {
                    "recipient_user_id": charlie_id,
                    "permission": "view",
                    "expires_at": future_iso,
                    "wrapped_dek": _wrapped_dek(1, "Charlie"),
                },
            ],
        },
    )
    assert fam_share.status_code == 201
    assert len(bob.get(f"/api/v1/families/{family_id}/documents/shared-with-me").json()) == 1
    assert len(charlie.get("/api/v1/shared-with-me").json()) == 1

    # Simulate share expiration for Charlie.
    charlie_share = db_session.scalar(
        select(DocumentShare).where(
            DocumentShare.document_id == uuid.UUID(doc_id),
            DocumentShare.recipient_user_id == uuid.UUID(charlie_id),
        )
    )
    assert charlie_share is not None
    charlie_share.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db_session.add(charlie_share)
    db_session.commit()

    expired_resp = charlie.get(f"/api/v1/families/{family_id}/documents/{doc_id}")
    assert expired_resp.status_code == 403
    assert expired_resp.json()["error"]["code"] == "share_expired"
    assert charlie.get("/api/v1/shared-with-me").json() == []

    # Removing Bob from the family immediately blocks his access too.
    assert alice.delete(f"/api/v1/families/{family_id}/members/{bob_id}").status_code == 204
    assert bob.get(f"/api/v1/families/{family_id}/documents/{doc_id}").status_code == 403
    assert bob.get("/api/v1/shared-with-me").json() == []

    # Make private revokes all remaining shares and non-owner wraps.
    assert (
        alice.post(f"/api/v1/families/{family_id}/documents/{doc_id}/make-private").status_code
        == 204
    )
    remaining_wraps = list(
        db_session.scalars(
            select(DocumentKeyWrap).where(DocumentKeyWrap.document_id == uuid.UUID(doc_id))
        ).all()
    )
    assert len(remaining_wraps) == 1
