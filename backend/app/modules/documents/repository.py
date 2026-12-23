"""Database repository for Document and DocumentKeyWrap records."""

import uuid
from datetime import date, datetime
from typing import Literal

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.modules.documents.models import Document, DocumentKeyWrap
from app.modules.families.models import FamilyMembership, MembershipStatus
from app.modules.sharing.models import DocumentShare, SharePermission
from app.modules.users.models import User, utc_now


class DocumentRepository:
    """Encapsulates SQL queries for encrypted document metadata and wrapped keys."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_id(self, document_id: uuid.UUID) -> Document | None:
        return self.db.get(Document, document_id)

    def get_by_id_in_family(
        self, *, document_id: uuid.UUID, family_id: uuid.UUID
    ) -> Document | None:
        stmt = select(Document).where(
            Document.id == document_id,
            Document.family_id == family_id,
        )
        return self.db.scalar(stmt)

    def get_key_wrap_for_user(
        self, *, document_id: uuid.UUID, user_id: uuid.UUID
    ) -> DocumentKeyWrap | None:
        stmt = select(DocumentKeyWrap).where(
            DocumentKeyWrap.document_id == document_id,
            DocumentKeyWrap.user_id == user_id,
        )
        return self.db.scalar(stmt)

    def create_document_with_key_wrap(
        self,
        *,
        document_id: uuid.UUID,
        family_id: uuid.UUID,
        owner_user_id: uuid.UUID,
        title: str,
        category: str,
        tags: list[str],
        mime_type: str,
        original_size_bytes: int,
        ciphertext_size_bytes: int,
        ciphertext_sha256: str,
        plaintext_fingerprint: str | None = None,
        storage_object_key: str,
        expiration_date: date | None,
        wrapped_dek_envelope: dict,
    ) -> Document:
        doc = Document(
            id=document_id,
            family_id=family_id,
            owner_user_id=owner_user_id,
            title=title,
            category=category,
            tags=tags,
            mime_type=mime_type,
            original_size_bytes=original_size_bytes,
            ciphertext_size_bytes=ciphertext_size_bytes,
            ciphertext_sha256=ciphertext_sha256,
            plaintext_fingerprint=plaintext_fingerprint.lower() if plaintext_fingerprint else None,
            storage_object_key=storage_object_key,
            expiration_date=expiration_date,
        )
        self.db.add(doc)
        self.db.flush()

        wrap = DocumentKeyWrap(
            document_id=doc.id,
            user_id=owner_user_id,
            wrapped_dek_envelope=wrapped_dek_envelope,
        )
        self.db.add(wrap)
        self.db.flush()
        return doc

    def list_for_owner(
        self,
        *,
        family_id: uuid.UUID,
        owner_user_id: uuid.UUID,
        include_deleted: bool = False,
        category: str | None = None,
        search: str | None = None,
    ) -> list[Document]:
        stmt = select(Document).where(
            Document.family_id == family_id,
            Document.owner_user_id == owner_user_id,
        )
        if not include_deleted:
            stmt = stmt.where(Document.deleted_at.is_(None))
        if category:
            stmt = stmt.where(Document.category == category)
        if search:
            stmt = stmt.where(Document.title.ilike(f"%{search.strip()}%"))

        stmt = stmt.order_by(Document.created_at.desc())
        return list(self.db.scalars(stmt).all())

    def get_usage_stats_for_user(self, user_id: uuid.UUID) -> tuple[int, int, int]:
        """Return (used_bytes_total, active_count, deleted_count) across all documents owned."""
        total_bytes_stmt = (
            select(func.coalesce(func.sum(Document.ciphertext_size_bytes), 0))
            .where(Document.owner_user_id == user_id)
        )
        active_stmt = (
            select(func.count())
            .select_from(Document)
            .where(Document.owner_user_id == user_id, Document.deleted_at.is_(None))
        )
        deleted_stmt = (
            select(func.count())
            .select_from(Document)
            .where(Document.owner_user_id == user_id, Document.deleted_at.is_not(None))
        )
        used_bytes = int(self.db.scalar(total_bytes_stmt) or 0)
        active_count = int(self.db.scalar(active_stmt) or 0)
        deleted_count = int(self.db.scalar(deleted_stmt) or 0)
        return used_bytes, active_count, deleted_count

    def soft_delete(self, doc: Document) -> Document:
        doc.deleted_at = utc_now()
        self.db.add(doc)
        self.db.flush()
        return doc

    def restore(self, doc: Document) -> Document:
        doc.deleted_at = None
        self.db.add(doc)
        self.db.flush()
        return doc

    def delete_permanently(self, doc: Document) -> None:
        self.db.delete(doc)
        self.db.flush()

    def upsert_key_wrap(
        self,
        *,
        document_id: uuid.UUID,
        user_id: uuid.UUID,
        wrapped_dek_envelope: dict,
    ) -> DocumentKeyWrap:
        existing = self.get_key_wrap_for_user(document_id=document_id, user_id=user_id)
        if existing is not None:
            existing.wrapped_dek_envelope = wrapped_dek_envelope
            self.db.add(existing)
            self.db.flush()
            return existing

        wrap = DocumentKeyWrap(
            document_id=document_id,
            user_id=user_id,
            wrapped_dek_envelope=wrapped_dek_envelope,
        )
        self.db.add(wrap)
        self.db.flush()
        return wrap

    def delete_key_wrap_for_user(
        self, *, document_id: uuid.UUID, user_id: uuid.UUID
    ) -> None:
        existing = self.get_key_wrap_for_user(document_id=document_id, user_id=user_id)
        if existing is not None:
            self.db.delete(existing)
            self.db.flush()

    def delete_non_owner_key_wraps(
        self, *, document_id: uuid.UUID, owner_user_id: uuid.UUID
    ) -> None:
        stmt = select(DocumentKeyWrap).where(
            DocumentKeyWrap.document_id == document_id,
            DocumentKeyWrap.user_id != owner_user_id,
        )
        for wrap in self.db.scalars(stmt).all():
            self.db.delete(wrap)
        self.db.flush()

    def touch_last_accessed(self, doc: Document) -> None:
        doc.last_accessed_at = utc_now()
        self.db.add(doc)
        self.db.flush()

    def list_accessible_for_user(
        self,
        *,
        user_id: uuid.UUID,
        now: datetime,
        family_id: uuid.UUID | None = None,
    ) -> list[tuple[Document, User, Literal["owner", "view", "download"]]]:
        """
        Return active non-deleted documents the user owns OR holds an active non-expired share for,
        restricted to families where the user holds an active membership.
        """
        owned_stmt = (
            select(Document, User)
            .join(User, Document.owner_user_id == User.id)
            .join(
                FamilyMembership,
                (FamilyMembership.family_id == Document.family_id)
                & (FamilyMembership.user_id == user_id),
            )
            .where(
                Document.owner_user_id == user_id,
                Document.deleted_at.is_(None),
                FamilyMembership.status == MembershipStatus.ACTIVE.value,
            )
        )
        if family_id is not None:
            owned_stmt = owned_stmt.where(Document.family_id == family_id)

        results: dict[uuid.UUID, tuple[Document, User, Literal["owner", "view", "download"]]] = {}
        for doc, owner in self.db.execute(owned_stmt).all():
            results[doc.id] = (doc, owner, "owner")

        shared_stmt = (
            select(Document, User, DocumentShare)
            .join(DocumentShare, DocumentShare.document_id == Document.id)
            .join(User, Document.owner_user_id == User.id)
            .join(
                FamilyMembership,
                (FamilyMembership.family_id == Document.family_id)
                & (FamilyMembership.user_id == user_id),
            )
            .where(
                DocumentShare.recipient_user_id == user_id,
                DocumentShare.revoked_at.is_(None),
                or_(DocumentShare.expires_at.is_(None), DocumentShare.expires_at > now),
                Document.deleted_at.is_(None),
                FamilyMembership.status == MembershipStatus.ACTIVE.value,
            )
        )
        if family_id is not None:
            shared_stmt = shared_stmt.where(Document.family_id == family_id)

        for doc, owner, share in self.db.execute(shared_stmt).all():
            if doc.id not in results:
                access: Literal["view", "download"] = (
                    "download" if share.permission == SharePermission.DOWNLOAD.value else "view"
                )
                results[doc.id] = (doc, owner, access)

        return list(results.values())
