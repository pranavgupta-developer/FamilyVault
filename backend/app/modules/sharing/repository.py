"""Database repository for DocumentShare records."""

import uuid
from datetime import datetime

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.modules.documents.models import Document
from app.modules.families.models import Family, FamilyMembership, MembershipStatus
from app.modules.sharing.models import DocumentShare
from app.modules.users.models import User, utc_now


class SharingRepository:
    """Encapsulates SQL queries for document sharing grants."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_share(
        self, *, document_id: uuid.UUID, recipient_user_id: uuid.UUID
    ) -> DocumentShare | None:
        stmt = select(DocumentShare).where(
            DocumentShare.document_id == document_id,
            DocumentShare.recipient_user_id == recipient_user_id,
        )
        return self.db.scalar(stmt)

    def get_by_id_in_document(
        self, *, share_id: uuid.UUID, document_id: uuid.UUID
    ) -> DocumentShare | None:
        stmt = select(DocumentShare).where(
            DocumentShare.id == share_id,
            DocumentShare.document_id == document_id,
        )
        return self.db.scalar(stmt)

    def upsert_share(
        self,
        *,
        document_id: uuid.UUID,
        family_id: uuid.UUID,
        shared_by_user_id: uuid.UUID,
        recipient_user_id: uuid.UUID,
        permission: str,
        share_scope: str,
        expires_at: datetime | None,
    ) -> DocumentShare:
        existing = self.get_share(
            document_id=document_id, recipient_user_id=recipient_user_id
        )
        if existing is not None:
            existing.shared_by_user_id = shared_by_user_id
            existing.permission = permission
            existing.share_scope = share_scope
            existing.expires_at = expires_at
            existing.revoked_at = None
            self.db.add(existing)
            self.db.flush()
            return existing

        share = DocumentShare(
            document_id=document_id,
            family_id=family_id,
            shared_by_user_id=shared_by_user_id,
            recipient_user_id=recipient_user_id,
            permission=permission,
            share_scope=share_scope,
            expires_at=expires_at,
        )
        self.db.add(share)
        self.db.flush()
        return share

    def list_for_document(self, document_id: uuid.UUID) -> list[tuple[DocumentShare, User]]:
        stmt = (
            select(DocumentShare, User)
            .join(User, DocumentShare.recipient_user_id == User.id)
            .where(DocumentShare.document_id == document_id)
            .order_by(DocumentShare.created_at.desc())
        )
        return list(self.db.execute(stmt).all())

    def list_shared_with_user(
        self,
        *,
        user_id: uuid.UUID,
        now: datetime,
        family_id: uuid.UUID | None = None,
    ) -> list[tuple[DocumentShare, Document, Family, User]]:
        stmt = (
            select(DocumentShare, Document, Family, User)
            .join(Document, DocumentShare.document_id == Document.id)
            .join(Family, DocumentShare.family_id == Family.id)
            .join(User, Document.owner_user_id == User.id)
            .join(
                FamilyMembership,
                (FamilyMembership.family_id == DocumentShare.family_id)
                & (FamilyMembership.user_id == user_id),
            )
            .where(
                DocumentShare.recipient_user_id == user_id,
                DocumentShare.revoked_at.is_(None),
                or_(DocumentShare.expires_at.is_(None), DocumentShare.expires_at > now),
                Document.deleted_at.is_(None),
                FamilyMembership.status == MembershipStatus.ACTIVE.value,
            )
            .order_by(DocumentShare.updated_at.desc())
        )
        if family_id is not None:
            stmt = stmt.where(DocumentShare.family_id == family_id)
        return list(self.db.execute(stmt).all())

    def revoke(self, share: DocumentShare) -> DocumentShare:
        if share.revoked_at is None:
            share.revoked_at = utc_now()
            self.db.add(share)
            self.db.flush()
        return share

    def revoke_all_for_document(self, document_id: uuid.UUID) -> list[DocumentShare]:
        stmt = select(DocumentShare).where(
            DocumentShare.document_id == document_id,
            DocumentShare.revoked_at.is_(None),
        )
        revoked: list[DocumentShare] = []
        now = utc_now()
        for share in self.db.scalars(stmt).all():
            share.revoked_at = now
            self.db.add(share)
            revoked.append(share)
        self.db.flush()
        return revoked
