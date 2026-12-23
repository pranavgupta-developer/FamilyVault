"""Tests for E2EE identity key backups, rotation, revocation, public-key isolation, and devices."""

from collections.abc import Callable

from fastapi.testclient import TestClient

STRONG_PASSWORD = "CorrectHorse99BatteryStaple"


def _register(client: TestClient, email: str, full_name: str) -> str:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": full_name, "password": STRONG_PASSWORD},
    )
    assert resp.status_code == 201
    return resp.json()["user_id"]


def _key_upload_payload(version: int, pub_suffix: str) -> dict:
    return {
        "key_version": version,
        "algorithm": "ECDH-P256-HKDF-SHA256-AES256GCM",
        "public_key_spki_b64": f"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE{pub_suffix}",
        "encrypted_private_key_passphrase": {
            "version": 1,
            "alg": "AES-256-GCM",
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": "Q2lwaGVydGV4dFBheWxvYWRGb3JUZXN0aW5nMTIzNDU=",
            "salt": "U2FsdEZvclRlc3RpbmdBZ2Fpbg==",
            "kdf": "argon2id",
            "kdfParams": {"m": 65536, "t": 3, "p": 1, "dkLen": 32},
        },
        "encrypted_private_key_recovery": {
            "version": 1,
            "alg": "AES-256-GCM",
            "iv": "BBBBBBBBBBBBBBBB",
            "ciphertext": "UmVjb3ZlcnlDaXBoZXJ0ZXh0UGF5bG9hZDEyMzQ1Njc=",
            "salt": "UmVjb3ZlcnlTYWx0MTIzNDU2Nzg=",
            "kdf": "hkdf-sha256",
        },
    }


def test_identity_key_upload_rotation_recovery_update_and_revocation(
    make_client: Callable[[], TestClient],
) -> None:
    alice = make_client()
    bob = make_client()
    _register(alice, "alice@example.com", "Alice")
    _register(bob, "bob@example.com", "Bob")

    # No key yet.
    assert alice.get("/api/v1/keys/identity/me").status_code == 404

    # Wrong initial version (2 instead of 1) is rejected.
    bad_ver = alice.post("/api/v1/keys/identity", json=_key_upload_payload(2, "v2"))
    assert bad_ver.status_code == 409

    # Upload v1.
    v1_resp = alice.post("/api/v1/keys/identity", json=_key_upload_payload(1, "v1"))
    assert v1_resp.status_code == 201
    v1_id = v1_resp.json()["id"]
    assert v1_resp.json()["key_version"] == 1
    assert v1_resp.json()["status"] == "active"

    # Update passphrase backup after recovery.
    updated_backup = _key_upload_payload(1, "v1")["encrypted_private_key_passphrase"]
    updated_backup["iv"] = "CCCCCCCCCCCCCCCC"
    patch_resp = alice.patch(
        f"/api/v1/keys/identity/{v1_id}/passphrase-backup",
        json={"encrypted_private_key_passphrase": updated_backup},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["encrypted_private_key_passphrase"]["iv"] == "CCCCCCCCCCCCCCCC"

    # Bob cannot update or revoke Alice's key.
    assert (
        bob.patch(
            f"/api/v1/keys/identity/{v1_id}/passphrase-backup",
            json={"encrypted_private_key_passphrase": updated_backup},
        ).status_code
        == 404
    )
    assert bob.post(f"/api/v1/keys/identity/{v1_id}/revoke").status_code == 404

    # Rotate to v2 -> v1 becomes rotated, v2 becomes active.
    v2_resp = alice.post("/api/v1/keys/identity", json=_key_upload_payload(2, "v2"))
    assert v2_resp.status_code == 201
    v2_id = v2_resp.json()["id"]
    assert alice.get("/api/v1/keys/identity/me").json()["key_version"] == 2

    history = alice.get("/api/v1/keys/identity/history").json()
    assert [(h["key_version"], h["status"]) for h in history] == [(2, "active"), (1, "rotated")]

    # Updating passphrase backup on non-active v1 is rejected.
    assert (
        alice.patch(
            f"/api/v1/keys/identity/{v1_id}/passphrase-backup",
            json={"encrypted_private_key_passphrase": updated_backup},
        ).status_code
        == 409
    )

    # Revoke v2.
    revoke_resp = alice.post(f"/api/v1/keys/identity/{v2_id}/revoke")
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["status"] == "revoked"
    assert alice.post(f"/api/v1/keys/identity/{v2_id}/revoke").status_code == 409
    assert alice.get("/api/v1/keys/identity/me").status_code == 404


def test_family_public_key_lookup_enforces_membership_and_never_leaks_private_backups(
    make_client: Callable[[], TestClient],
) -> None:
    alice = make_client()
    bob = make_client()
    outsider = make_client()

    _register(alice, "alice@example.com", "Alice")
    outsider_id = _register(outsider, "outsider@example.com", "Outsider")

    fam_a_id = alice.post("/api/v1/families", json={"name": "Family A"}).json()["id"]
    bob_token = alice.post(
        f"/api/v1/families/{fam_a_id}/invitations",
        json={"email": "bob@example.com", "role": "member"},
    ).json()["invite_token"]
    bob_id = bob.post(
        "/api/v1/auth/register-invite",
        json={"token": bob_token, "full_name": "Bob", "password": STRONG_PASSWORD},
    ).json()["user_id"]

    assert (
        bob.post("/api/v1/keys/identity", json=_key_upload_payload(1, "bobv1")).status_code
        == 201
    )
    assert (
        outsider.post("/api/v1/keys/identity", json=_key_upload_payload(1, "outv1")).status_code
        == 201
    )

    # Alice (same family) fetches Bob's public key ONLY (no encrypted private key fields).
    pub_resp = alice.get(f"/api/v1/families/{fam_a_id}/members/{bob_id}/public-key")
    assert pub_resp.status_code == 200
    body = pub_resp.json()
    assert body["user_id"] == bob_id
    assert body["key_version"] == 1
    assert "encrypted_private_key_passphrase" not in body
    assert "encrypted_private_key_recovery" not in body

    # Outsider cannot fetch Bob's public key through Family A.
    assert (
        outsider.get(f"/api/v1/families/{fam_a_id}/members/{bob_id}/public-key").status_code == 403
    )

    # Alice cannot fetch Outsider's public key through Family A.
    assert (
        alice.get(f"/api/v1/families/{fam_a_id}/members/{outsider_id}/public-key").status_code
        == 404
    )


def test_device_registration_listing_and_cross_user_revocation_isolation(
    make_client: Callable[[], TestClient],
) -> None:
    alice = make_client()
    bob = make_client()
    _register(alice, "alice@example.com", "Alice")
    _register(bob, "bob@example.com", "Bob")

    reg_resp = alice.post(
        "/api/v1/devices",
        json={
            "device_name": "Alice MacBook Pro",
            "algorithm": "ECDSA-P256",
            "device_public_key_spki_b64": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDevicePubKey123",
        },
    )
    assert reg_resp.status_code == 201
    device_id = reg_resp.json()["id"]
    assert reg_resp.json()["status"] == "active"
    assert len(reg_resp.json()["fingerprint_sha256"]) == 64

    # Bob sees zero devices and cannot revoke Alice's device.
    assert bob.get("/api/v1/devices").json() == []
    assert bob.post(f"/api/v1/devices/{device_id}/revoke").status_code == 404

    # Alice revokes her device.
    rev = alice.post(f"/api/v1/devices/{device_id}/revoke")
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"
    assert rev.json()["revoked_at"] is not None
    assert alice.post(f"/api/v1/devices/{device_id}/revoke").status_code == 409
