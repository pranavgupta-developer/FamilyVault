"""Document sharing authorization grant ORM model."""

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import DateTime, ForeignKey, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.modules.users.models import utc_now


class SharePermission(StrEnum):
    """Server-enforced access level for a shared document."""

    VIEW = "view"
    DOWNLOAD = "download"


class ShareScope(StrEnum):
    """Whether the share targets a selected member or family-wide distribution."""

    MEMBER = "member"
    FAMILY = "family"


class DocumentShare(Base):
    """
    Authorization record granting a specific family member access to an encrypted document.

    The recipient's wrapped DEK lives in `document_key_wraps` and is deleted on revocation.
    """

    __tablename__ = "document_shares"
    __table_args__ = (UniqueConstraint("document_id", "recipient_user_id"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    document_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("documents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    family_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("families.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    shared_by_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    recipient_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    permission: Mapped[str] = mapped_column(
        String(20), nullable=False, default=SharePermission.VIEW.value
    )
    share_scope: Mapped[str] = mapped_column(
        String(20), nullable=False, default=ShareScope.MEMBER.value
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), index=True, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )
