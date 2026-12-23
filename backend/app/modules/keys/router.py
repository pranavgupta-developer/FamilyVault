"""API routes for E2EE identity key backups, rotation, revocation, and public-key lookup."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.modules.auth.dependencies import CurrentUserDep
from app.modules.families.dependencies import FamilyMemberDep
from app.modules.keys.schemas import (
    FamilyMemberPublicKeyItem,
    IdentityKeyBundleResponse,
    IdentityKeyHistoryItem,
    IdentityKeyUploadRequest,
    PassphraseBackupUpdateRequest,
    PublicIdentityKeyResponse,
)
from app.modules.keys.service import IdentityKeyService

router = APIRouter(prefix="/api/v1", tags=["keys"])

DbSessionDep = Annotated[Session, Depends(get_db)]


@router.post(
    "/keys/identity",
    response_model=IdentityKeyBundleResponse,
    status_code=status.HTTP_201_CREATED,
)
def upload_identity_key(
    payload: IdentityKeyUploadRequest,
    current_user: CurrentUserDep,
    db: DbSessionDep,
) -> IdentityKeyBundleResponse:
    """Store initial or rotated public key and client-encrypted private key backups."""
    return IdentityKeyService(db).upload_or_rotate_key(user=current_user, payload=payload)


@router.get("/keys/identity/me", response_model=IdentityKeyBundleResponse)
def get_my_identity_key(
    current_user: CurrentUserDep,
    db: DbSessionDep,
) -> IdentityKeyBundleResponse:
    """Retrieve the current user's active public key and encrypted private key backups."""
    return IdentityKeyService(db).get_my_active_bundle(user=current_user)


@router.get("/keys/identity/history", response_model=list[IdentityKeyHistoryItem])
def list_my_identity_key_history(
    current_user: CurrentUserDep,
    db: DbSessionDep,
) -> list[IdentityKeyHistoryItem]:
    """List key versions and status for the current user."""
    return IdentityKeyService(db).list_my_keys(user=current_user)


@router.patch(
    "/keys/identity/{key_id}/passphrase-backup",
    response_model=IdentityKeyBundleResponse,
)
def update_passphrase_backup(
    key_id: uuid.UUID,
    payload: PassphraseBackupUpdateRequest,
    current_user: CurrentUserDep,
    db: DbSessionDep,
) -> IdentityKeyBundleResponse:
    """Update passphrase-wrapped key backup after client-side recovery."""
    return IdentityKeyService(db).update_passphrase_backup(
        user=current_user,
        key_id=key_id,
        payload=payload,
    )


@router.post("/keys/identity/{key_id}/revoke", response_model=IdentityKeyHistoryItem)
def revoke_identity_key(
    key_id: uuid.UUID,
    current_user: CurrentUserDep,
    db: DbSessionDep,
) -> IdentityKeyHistoryItem:
    """Revoke one of the current user's identity keys."""
    return IdentityKeyService(db).revoke_key(user=current_user, key_id=key_id)


@router.get(
    "/families/{family_id}/members/{member_user_id}/public-key",
    response_model=PublicIdentityKeyResponse,
)
def get_family_member_public_key(
    member_user_id: uuid.UUID,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
) -> PublicIdentityKeyResponse:
    """Return an active family member's public key for client-side DEK wrapping."""
    return IdentityKeyService(db).get_family_member_public_key(
        ctx=ctx,
        target_user_id=member_user_id,
    )


@router.get(
    "/families/{family_id}/public-keys",
    response_model=list[FamilyMemberPublicKeyItem],
)
def list_family_public_keys(
    ctx: FamilyMemberDep,
    db: DbSessionDep,
) -> list[FamilyMemberPublicKeyItem]:
    """List active family members and their public keys for client-side DEK wrapping."""
    return IdentityKeyService(db).list_family_public_keys(ctx=ctx)
