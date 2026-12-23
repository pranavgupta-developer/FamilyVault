"""Tests for family creation, invitations, roles, and cross-family isolation."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_token
from app.modules.families.models import FamilyInvitation

STRONG_PASSWORD = "CorrectHorse99BatteryStaple"


def _register_user(client: TestClient, email: str, full_name: str) -> dict:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": full_name, "password": STRONG_PASSWORD},
    )
    assert resp.status_code == 201
    return resp.json()


def test_family_creation_invitation_registration_and_acceptance(
    make_client: Callable[[], TestClient],
    db_session: Session,
) -> None:
    alice = make_client()
    bob = make_client()
    charlie = make_client()

    _register_user(alice, "alice@example.com", "Alice Admin")
    _register_user(charlie, "charlie@example.com", "Charlie Existing")

    # Alice creates a family and automatically becomes admin.
    fam_resp = alice.post("/api/v1/families", json={"name": "Gupta Family"})
    assert fam_resp.status_code == 201
    family_id = fam_resp.json()["id"]
    assert fam_resp.json()["my_role"] == "admin"

    # Alice invites Bob (new user) as member and Charlie (existing user) as viewer.
    inv_bob = alice.post(
        f"/api/v1/families/{family_id}/invitations",
        json={"email": "bob@example.com", "role": "member"},
    )
    assert inv_bob.status_code == 201
    bob_token = inv_bob.json()["invite_token"]

    # Token must be stored hashed in the DB, never in plaintext.
    inv_row = db_session.scalar(
        select(FamilyInvitation).where(FamilyInvitation.invitee_email == "bob@example.com")
    )
    assert inv_row is not None
    assert inv_row.token_hash == hash_token(bob_token)
    assert inv_row.token_hash != bob_token

    # Safe preview works before registration.
    preview = bob.get("/api/v1/invitations/preview", params={"token": bob_token})
    assert preview.status_code == 200
    assert preview.json()["family_name"] == "Gupta Family"
    assert preview.json()["role"] == "member"
    assert preview.json()["status"] == "pending"

    # Bob registers via the invitation token and joins automatically.
    bob_reg = bob.post(
        "/api/v1/auth/register-invite",
        json={"token": bob_token, "full_name": "Bob Member", "password": STRONG_PASSWORD},
    )
    assert bob_reg.status_code == 201
    assert bob_reg.json()["joined_family_id"] == family_id

    # Reusing Bob's single-use token fails.
    reuse = make_client().post(
        "/api/v1/auth/register-invite",
        json={"token": bob_token, "full_name": "Imposter", "password": STRONG_PASSWORD},
    )
    assert reuse.status_code == 400

    # Charlie (existing user) cannot accept a wrong-email invitation, but can accept his own.
    inv_charlie = alice.post(
        f"/api/v1/families/{family_id}/invitations",
        json={"email": "charlie@example.com", "role": "viewer"},
    )
    charlie_token = inv_charlie.json()["invite_token"]

    wrong_user_accept = bob.post("/api/v1/invitations/accept", json={"token": charlie_token})
    assert wrong_user_accept.status_code == 403

    charlie_accept = charlie.post("/api/v1/invitations/accept", json={"token": charlie_token})
    assert charlie_accept.status_code == 200
    assert charlie_accept.json()["my_role"] == "viewer"

    members = alice.get(f"/api/v1/families/{family_id}/members")
    assert members.status_code == 200
    assert {m["email"]: m["role"] for m in members.json()} == {
        "alice@example.com": "admin",
        "bob@example.com": "member",
        "charlie@example.com": "viewer",
    }


def test_cross_family_isolation_and_role_enforcement(
    make_client: Callable[[], TestClient],
) -> None:
    alice = make_client()
    bob = make_client()
    outsider = make_client()

    _register_user(alice, "alice@example.com", "Alice")
    _register_user(outsider, "outsider@example.com", "Outsider")

    fam_a_id = alice.post("/api/v1/families", json={"name": "Family A"}).json()["id"]
    fam_b_id = outsider.post("/api/v1/families", json={"name": "Family B"}).json()["id"]

    # Invite Bob as member of Family A.
    bob_token = alice.post(
        f"/api/v1/families/{fam_a_id}/invitations",
        json={"email": "bob@example.com", "role": "member"},
    ).json()["invite_token"]
    bob_user_id = bob.post(
        "/api/v1/auth/register-invite",
        json={"token": bob_token, "full_name": "Bob", "password": STRONG_PASSWORD},
    ).json()["user_id"]

    # Cross-family isolation: Outsider cannot see or access Family A; Alice cannot access Family B.
    assert [f["id"] for f in outsider.get("/api/v1/families").json()] == [fam_b_id]
    assert outsider.get(f"/api/v1/families/{fam_a_id}").status_code == 403
    assert outsider.get(f"/api/v1/families/{fam_a_id}/members").status_code == 403
    assert (
        outsider.post(
            f"/api/v1/families/{fam_a_id}/invitations",
            json={"email": "x@example.com", "role": "viewer"},
        ).status_code
        == 403
    )
    assert alice.get(f"/api/v1/families/{fam_b_id}").status_code == 403

    # Role enforcement: Bob (member) can view Family A members, but cannot manage invitations/roles.
    assert bob.get(f"/api/v1/families/{fam_a_id}/members").status_code == 200
    assert (
        bob.post(
            f"/api/v1/families/{fam_a_id}/invitations",
            json={"email": "z@example.com", "role": "member"},
        ).status_code
        == 403
    )
    assert bob.get(f"/api/v1/families/{fam_a_id}/invitations").status_code == 403
    assert (
        bob.patch(
            f"/api/v1/families/{fam_a_id}/members/{bob_user_id}/role",
            json={"role": "admin"},
        ).status_code
        == 403
    )

    # Admin updates Bob's role to viewer, then removes Bob; Bob immediately loses access.
    role_update = alice.patch(
        f"/api/v1/families/{fam_a_id}/members/{bob_user_id}/role",
        json={"role": "viewer"},
    )
    assert role_update.status_code == 200
    assert role_update.json()["role"] == "viewer"

    remove = alice.delete(f"/api/v1/families/{fam_a_id}/members/{bob_user_id}")
    assert remove.status_code == 204
    assert bob.get(f"/api/v1/families/{fam_a_id}").status_code == 403
    assert bob.get(f"/api/v1/families/{fam_a_id}/members").status_code == 403
    assert bob.get("/api/v1/families").json() == []


def test_last_admin_protection_and_invitation_revocation_and_expiry(
    make_client: Callable[[], TestClient],
    db_session: Session,
) -> None:
    alice = make_client()
    alice_id = _register_user(alice, "alice@example.com", "Alice")["user_id"]
    family_id = alice.post("/api/v1/families", json={"name": "Solo Admin Family"}).json()["id"]

    # Last active admin cannot demote self, remove self, or leave.
    assert (
        alice.patch(
            f"/api/v1/families/{family_id}/members/{alice_id}/role",
            json={"role": "member"},
        ).status_code
        == 409
    )
    assert alice.delete(f"/api/v1/families/{family_id}/members/{alice_id}").status_code == 409
    assert alice.post(f"/api/v1/families/{family_id}/leave").status_code == 409

    # Create and revoke an invitation.
    inv = alice.post(
        f"/api/v1/families/{family_id}/invitations",
        json={"email": "revoked@example.com", "role": "member"},
    ).json()
    assert (
        alice.delete(f"/api/v1/families/{family_id}/invitations/{inv['id']}").status_code == 204
    )
    assert (
        make_client()
        .post(
            "/api/v1/auth/register-invite",
            json={
                "token": inv["invite_token"],
                "full_name": "Revoked User",
                "password": STRONG_PASSWORD,
            },
        )
        .status_code
        == 400
    )

    # Expired invitation is rejected.
    exp_inv = alice.post(
        f"/api/v1/families/{family_id}/invitations",
        json={"email": "expired@example.com", "role": "member"},
    ).json()
    inv_row = db_session.scalar(
        select(FamilyInvitation).where(FamilyInvitation.invitee_email == "expired@example.com")
    )
    assert inv_row is not None
    inv_row.expires_at = datetime.now(UTC) - timedelta(hours=1)
    db_session.add(inv_row)
    db_session.commit()

    assert (
        make_client()
        .post(
            "/api/v1/auth/register-invite",
            json={
                "token": exp_inv["invite_token"],
                "full_name": "Late User",
                "password": STRONG_PASSWORD,
            },
        )
        .status_code
        == 400
    )
