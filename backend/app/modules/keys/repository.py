"""Repository for UserIdentityKey queries."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.modules.keys.models import IdentityKeyStatus, UserIdentityKey
from app.modules.users.models import utc_now


class IdentityKeyRepository:
    """Encapsulates SQL queries for user identity keys and encrypted backups."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_max_version(self, user_id: uuid.UUID) -> int:
        stmt = select(func.max(UserIdentityKey.key_version)).where(
            UserIdentityKey.user_id == user_id
        )
        return int(self.db.scalar(stmt) or 0)

    def get_active_for_user(self, user_id: uuid.UUID) -> UserIdentityKey | None:
        stmt = (
            select(UserIdentityKey)
            .where(
                UserIdentityKey.user_id == user_id,
                UserIdentityKey.status == IdentityKeyStatus.ACTIVE.value,
            )
            .order_by(UserIdentityKey.key_version.desc())
        )
        return self.db.scalar(stmt)

    def get_by_id_for_user(
        self, *, key_id: uuid.UUID, user_id: uuid.UUID
    ) -> UserIdentityKey | None:
        stmt = select(UserIdentityKey).where(
            UserIdentityKey.id == key_id,
            UserIdentityKey.user_id == user_id,
        )
        return self.db.scalar(stmt)

    def list_for_user(self, user_id: uuid.UUID) -> list[UserIdentityKey]:
        stmt = (
            select(UserIdentityKey)
            .where(UserIdentityKey.user_id == user_id)
            .order_by(UserIdentityKey.key_version.desc())
        )
        return list(self.db.scalars(stmt).all())

    def mark_active_keys_rotated(self, user_id: uuid.UUID) -> None:
        stmt = select(UserIdentityKey).where(
            UserIdentityKey.user_id == user_id,
            UserIdentityKey.status == IdentityKeyStatus.ACTIVE.value,
        )
        for existing in self.db.scalars(stmt).all():
            existing.status = IdentityKeyStatus.ROTATED.value
            self.db.add(existing)
        self.db.flush()

    def create(
        self,
        *,
        user_id: uuid.UUID,
        key_version: int,
        algorithm: str,
        public_key_spki: str,
        encrypted_private_key_passphrase: dict,
        encrypted_private_key_recovery: dict,
    ) -> UserIdentityKey:
        key_record = UserIdentityKey(
            user_id=user_id,
            key_version=key_version,
            algorithm=algorithm,
            public_key_spki=public_key_spki,
            encrypted_private_key_passphrase=encrypted_private_key_passphrase,
            encrypted_private_key_recovery=encrypted_private_key_recovery,
            status=IdentityKeyStatus.ACTIVE.value,
        )
        self.db.add(key_record)
        self.db.flush()
        return key_record

    def update_passphrase_backup(
        self, key_record: UserIdentityKey, encrypted_passphrase_backup: dict
    ) -> UserIdentityKey:
        key_record.encrypted_private_key_passphrase = encrypted_passphrase_backup
        self.db.add(key_record)
        self.db.flush()
        return key_record

    def mark_revoked(self, key_record: UserIdentityKey) -> UserIdentityKey:
        key_record.status = IdentityKeyStatus.REVOKED.value
        key_record.revoked_at = utc_now()
        self.db.add(key_record)
        self.db.flush()
        return key_record
