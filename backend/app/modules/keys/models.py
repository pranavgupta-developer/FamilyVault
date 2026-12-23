"""User identity key metadata and encrypted key backup ORM model."""

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.modules.users.models import utc_now


class IdentityKeyStatus(StrEnum):
    """Lifecycle status of an account identity key pair."""

    ACTIVE = "active"
    ROTATED = "rotated"
    REVOKED = "revoked"


class UserIdentityKey(Base):
    """
    Stores a user's public identity key and client-encrypted private key backups.
    The server never receives plaintext private keys, passphrases, or recovery codes.
    """

    __tablename__ = "user_identity_keys"
    __table_args__ = (UniqueConstraint("user_id", "key_version"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    public_key_spki: Mapped[str] = mapped_column(Text, nullable=False)
    encrypted_private_key_passphrase: Mapped[dict] = mapped_column(JSON, nullable=False)
    encrypted_private_key_recovery: Mapped[dict] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=IdentityKeyStatus.ACTIVE.value
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
