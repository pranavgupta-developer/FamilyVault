"""Business logic for identity key backups, rotation, revocation, and public-key lookup."""

import logging
import uuid

from fastapi import status
from sqlalchemy.orm import Session

from app.core.exceptions import AppError
from app.modules.audit.repository import AuditRepository
from app.modules.families.dependencies import FamilyMembershipContext
from app.modules.families.repository import FamilyRepository
from app.modules.keys.models import IdentityKeyStatus, UserIdentityKey
from app.modules.keys.repository import IdentityKeyRepository
from app.modules.keys.schemas import (
    FamilyMemberPublicKeyItem,
    IdentityKeyBundleResponse,
    IdentityKeyHistoryItem,
    IdentityKeyUploadRequest,
    PassphraseBackupSchema,
    PassphraseBackupUpdateRequest,
    PublicIdentityKeyResponse,
    RecoveryBackupSchema,
)
from app.modules.users.models import User

logger = logging.getLogger(__name__)


def _to_bundle_response(record: UserIdentityKey) -> IdentityKeyBundleResponse:
    return IdentityKeyBundleResponse(
        id=record.id,
        user_id=record.user_id,
        key_version=record.key_version,
        algorithm=record.algorithm,
        public_key_spki_b64=record.public_key_spki,
        encrypted_private_key_passphrase=PassphraseBackupSchema.model_validate(
            record.encrypted_private_key_passphrase
        ),
        encrypted_private_key_recovery=RecoveryBackupSchema.model_validate(
            record.encrypted_private_key_recovery
        ),
        status=record.status,
        created_at=record.created_at,
    )


class IdentityKeyService:
    """Manages opaque client-encrypted key backups and authorized public-key distribution."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.keys = IdentityKeyRepository(db)
        self.families = FamilyRepository(db)
        self.audit = AuditRepository(db)

    def upload_or_rotate_key(
        self, *, user: User, payload: IdentityKeyUploadRequest
    ) -> IdentityKeyBundleResponse:
        expected_version = self.keys.get_max_version(user.id) + 1
        if payload.key_version != expected_version:
            raise AppError(
                f"Expected next key version {expected_version}.",
                code="invalid_key_version",
                status_code=status.HTTP_409_CONFLICT,
            )

        self.keys.mark_active_keys_rotated(user.id)
        record = self.keys.create(
            user_id=user.id,
            key_version=payload.key_version,
            algorithm=payload.algorithm,
            public_key_spki=payload.public_key_spki_b64,
            encrypted_private_key_passphrase=payload.encrypted_private_key_passphrase.model_dump(),
            encrypted_private_key_recovery=payload.encrypted_private_key_recovery.model_dump(),
        )
        self.audit.record(
            user_id=user.id,
            action="identity_key_uploaded",
            resource_type="identity_key",
            resource_id=str(record.id),
            details={"key_version": record.key_version},
        )
        self.db.commit()
        self.db.refresh(record)

        logger.info(
            "Identity key uploaded",
            extra={"user_id": str(user.id), "key_version": record.key_version},
        )
        return _to_bundle_response(record)

    def get_my_active_bundle(self, *, user: User) -> IdentityKeyBundleResponse:
        record = self.keys.get_active_for_user(user.id)
        if record is None:
            raise AppError(
                "No active identity key found. Initialize your vault keys first.",
                code="identity_key_not_initialized",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        return _to_bundle_response(record)

    def list_my_keys(self, *, user: User) -> list[IdentityKeyHistoryItem]:
        records = self.keys.list_for_user(user.id)
        return [
            IdentityKeyHistoryItem(
                id=r.id,
                key_version=r.key_version,
                algorithm=r.algorithm,
                status=r.status,
                created_at=r.created_at,
                revoked_at=r.revoked_at,
            )
            for r in records
        ]

    def update_passphrase_backup(
        self,
        *,
        user: User,
        key_id: uuid.UUID,
        payload: PassphraseBackupUpdateRequest,
    ) -> IdentityKeyBundleResponse:
        record = self.keys.get_by_id_for_user(key_id=key_id, user_id=user.id)
        if record is None:
            raise AppError(
                "Identity key not found.",
                code="identity_key_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        if record.status != IdentityKeyStatus.ACTIVE.value:
            raise AppError(
                "Only an active identity key backup can be updated.",
                code="identity_key_inactive",
                status_code=status.HTTP_409_CONFLICT,
            )

        updated = self.keys.update_passphrase_backup(
            record, payload.encrypted_private_key_passphrase.model_dump()
        )
        self.db.commit()
        self.db.refresh(updated)
        logger.info(
            "Passphrase key backup updated after recovery",
            extra={"user_id": str(user.id), "key_version": updated.key_version},
        )
        return _to_bundle_response(updated)

    def revoke_key(self, *, user: User, key_id: uuid.UUID) -> IdentityKeyHistoryItem:
        record = self.keys.get_by_id_for_user(key_id=key_id, user_id=user.id)
        if record is None:
            raise AppError(
                "Identity key not found.",
                code="identity_key_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        if record.status == IdentityKeyStatus.REVOKED.value:
            raise AppError(
                "Identity key is already revoked.",
                code="identity_key_already_revoked",
                status_code=status.HTTP_409_CONFLICT,
            )

        revoked = self.keys.mark_revoked(record)
        self.audit.record(
            user_id=user.id,
            action="identity_key_revoked",
            resource_type="identity_key",
            resource_id=str(revoked.id),
            details={"key_version": revoked.key_version},
        )
        self.db.commit()
        self.db.refresh(revoked)
        logger.info(
            "Identity key revoked",
            extra={"user_id": str(user.id), "key_version": revoked.key_version},
        )
        return IdentityKeyHistoryItem(
            id=revoked.id,
            key_version=revoked.key_version,
            algorithm=revoked.algorithm,
            status=revoked.status,
            created_at=revoked.created_at,
            revoked_at=revoked.revoked_at,
        )

    def get_family_member_public_key(
        self,
        *,
        ctx: FamilyMembershipContext,
        target_user_id: uuid.UUID,
    ) -> PublicIdentityKeyResponse:
        target_membership = self.families.get_active_membership(
            family_id=ctx.family.id,
            user_id=target_user_id,
        )
        if target_membership is None:
            raise AppError(
                "Target user is not an active member of this family.",
                code="member_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        active_key = self.keys.get_active_for_user(target_user_id)
        if active_key is None:
            raise AppError(
                "This family member has not initialized their E2EE public key yet.",
                code="member_public_key_missing",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        return PublicIdentityKeyResponse(
            user_id=target_user_id,
            key_version=active_key.key_version,
            algorithm=active_key.algorithm,
            public_key_spki_b64=active_key.public_key_spki,
        )

    def list_family_public_keys(
        self, *, ctx: FamilyMembershipContext
    ) -> list[FamilyMemberPublicKeyItem]:
        members = self.families.list_active_members(ctx.family.id)
        items: list[FamilyMemberPublicKeyItem] = []
        for membership, member_user in members:
            active_key = self.keys.get_active_for_user(member_user.id)
            items.append(
                FamilyMemberPublicKeyItem(
                    user_id=member_user.id,
                    full_name=member_user.full_name,
                    email=member_user.email,
                    role=membership.role,
                    key_version=active_key.key_version if active_key else None,
                    algorithm=active_key.algorithm if active_key else None,
                    public_key_spki_b64=active_key.public_key_spki if active_key else None,
                )
            )
        return items
