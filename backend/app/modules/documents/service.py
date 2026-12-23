"""Business logic for encrypted document storage, validation, quota, and ownership."""

import logging
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Literal

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import AppError
from app.core.security import ensure_utc
from app.modules.audit.repository import AuditRepository
from app.modules.documents.models import CATEGORY_LABELS, Document, DocumentCategory
from app.modules.documents.repository import DocumentRepository
from app.modules.documents.schemas import (
    AccessibleDocumentItem,
    CategoryCountItem,
    DashboardSummaryResponse,
    DocumentDetailResponse,
    DocumentMetadataUpdateRequest,
    DocumentSummaryResponse,
    DocumentUploadMetadata,
    StorageQuotaResponse,
    WrappedDekEnvelopeSchema,
)
from app.modules.families.dependencies import FamilyMembershipContext
from app.modules.notifications.models import Notification
from app.modules.sharing.models import SharePermission
from app.modules.sharing.repository import SharingRepository
from app.modules.storage.service import LocalBlobStorage
from app.modules.users.models import User

logger = logging.getLogger(__name__)

# Versioned FamilyVault envelope magic header ("FVENC01" + v1 + AES-GCM alg 1)
_ENVELOPE_PREFIX = b"FVENC01\x01\x01"
_MIN_ENVELOPE_BYTES = 7 + 1 + 1 + 12 + 16


def _to_summary(doc: Document) -> DocumentSummaryResponse:
    return DocumentSummaryResponse(
        id=doc.id,
        family_id=doc.family_id,
        owner_user_id=doc.owner_user_id,
        title=doc.title,
        category=DocumentCategory(doc.category),
        tags=list(doc.tags or []),
        mime_type=doc.mime_type,
        original_size_bytes=doc.original_size_bytes,
        ciphertext_size_bytes=doc.ciphertext_size_bytes,
        ciphertext_sha256=doc.ciphertext_sha256,
        plaintext_fingerprint=doc.plaintext_fingerprint,
        encryption_version=doc.encryption_version,
        cipher_algorithm=doc.cipher_algorithm,
        expiration_date=doc.expiration_date,
        last_accessed_at=doc.last_accessed_at,
        deleted_at=doc.deleted_at,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


def _to_accessible_item(
    doc: Document,
    owner: User,
    access_type: Literal["owner", "view", "download"],
) -> AccessibleDocumentItem:
    return AccessibleDocumentItem(
        **_to_summary(doc).model_dump(),
        owner_name=owner.full_name,
        owner_email=owner.email,
        access_type=access_type,
    )


class DocumentService:
    """Handles encrypted uploads/downloads, owner isolation, soft deletion, and quotas."""

    def __init__(self, db: Session, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.docs = DocumentRepository(db)
        self.shares = SharingRepository(db)
        self.storage = LocalBlobStorage(settings.storage_local_path)
        self.audit = AuditRepository(db)

    def _authorize_read_document(
        self,
        *,
        ctx: FamilyMembershipContext,
        document_id: uuid.UUID,
        require_download: bool,
    ) -> tuple[Document, Literal["owner", "view", "download"]]:
        doc = self.docs.get_by_id_in_family(document_id=document_id, family_id=ctx.family.id)
        if doc is None:
            raise AppError(
                "Document not found.",
                code="document_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        if doc.owner_user_id == ctx.user.id:
            return doc, "owner"

        if doc.deleted_at is not None:
            raise AppError(
                "Document is unavailable.",
                code="document_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        share = self.shares.get_share(document_id=doc.id, recipient_user_id=ctx.user.id)
        if share is None or share.revoked_at is not None:
            raise AppError(
                "You do not have permission to access this private document.",
                code="document_access_denied",
                status_code=status.HTTP_403_FORBIDDEN,
            )

        if share.expires_at is not None and ensure_utc(share.expires_at) <= datetime.now(UTC):
            raise AppError(
                "Your sharing access to this document has expired.",
                code="share_expired",
                status_code=status.HTTP_403_FORBIDDEN,
            )

        if require_download and share.permission != SharePermission.DOWNLOAD.value:
            raise AppError(
                "Download permission is required. This document is shared as view-only.",
                code="download_permission_required",
                status_code=status.HTTP_403_FORBIDDEN,
            )

        perm: Literal["view", "download"] = (
            "download" if share.permission == SharePermission.DOWNLOAD.value else "view"
        )
        return doc, perm

    def _require_owned_document(
        self, *, ctx: FamilyMembershipContext, document_id: uuid.UUID
    ) -> Document:
        doc = self.docs.get_by_id_in_family(document_id=document_id, family_id=ctx.family.id)
        if doc is None:
            raise AppError(
                "Document not found.",
                code="document_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        if doc.owner_user_id != ctx.user.id:
            raise AppError(
                "You do not have permission to access this private document.",
                code="document_access_denied",
                status_code=status.HTTP_403_FORBIDDEN,
            )
        return doc

    def upload_encrypted_document(
        self,
        *,
        ctx: FamilyMembershipContext,
        metadata: DocumentUploadMetadata,
        encrypted_bytes: bytes,
    ) -> DocumentSummaryResponse:
        if len(encrypted_bytes) < _MIN_ENVELOPE_BYTES or not encrypted_bytes.startswith(
            _ENVELOPE_PREFIX
        ):
            raise AppError(
                "Uploaded payload must be a valid FVENC01 encrypted envelope; "
                "plaintext files are rejected.",
                code="plaintext_or_invalid_envelope_rejected",
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        if len(encrypted_bytes) > self.settings.max_upload_size_bytes:
            raise AppError(
                "Encrypted file exceeds maximum allowed upload size.",
                code="file_too_large",
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            )

        if self.docs.get_by_id(metadata.document_id) is not None:
            raise AppError(
                "A document with this identifier already exists.",
                code="document_already_exists",
                status_code=status.HTTP_409_CONFLICT,
            )

        used_bytes, _, _ = self.docs.get_usage_stats_for_user(ctx.user.id)
        if used_bytes + len(encrypted_bytes) > self.settings.default_user_storage_quota_bytes:
            raise AppError(
                "Storage quota exceeded. Permanently delete unused documents to free space.",
                code="storage_quota_exceeded",
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            )

        stored = self.storage.put_encrypted_blob(
            encrypted_bytes,
            expected_sha256=metadata.ciphertext_sha256,
        )

        try:
            doc = self.docs.create_document_with_key_wrap(
                document_id=metadata.document_id,
                family_id=ctx.family.id,
                owner_user_id=ctx.user.id,
                title=metadata.title,
                category=metadata.category.value,
                tags=metadata.tags,
                mime_type=metadata.mime_type,
                original_size_bytes=metadata.original_size_bytes,
                ciphertext_size_bytes=stored.size_bytes,
                ciphertext_sha256=stored.sha256_hex,
                plaintext_fingerprint=metadata.plaintext_fingerprint,
                storage_object_key=stored.object_key,
                expiration_date=metadata.expiration_date,
                wrapped_dek_envelope=metadata.wrapped_dek.model_dump(),
            )
            self.audit.record(
                user_id=ctx.user.id,
                family_id=ctx.family.id,
                action="document_uploaded",
                resource_type="document",
                resource_id=str(doc.id),
                details={
                    "category": doc.category,
                    "ciphertext_size_bytes": doc.ciphertext_size_bytes,
                },
            )
            self.db.commit()
            self.db.refresh(doc)
        except Exception:
            self.db.rollback()
            self.storage.delete_blob(stored.object_key)
            raise

        logger.info(
            "Encrypted document uploaded",
            extra={
                "family_id": str(ctx.family.id),
                "document_id": str(doc.id),
                "user_id": str(ctx.user.id),
                "ciphertext_size_bytes": doc.ciphertext_size_bytes,
            },
        )
        return _to_summary(doc)

    def list_documents(
        self,
        *,
        ctx: FamilyMembershipContext,
        include_deleted: bool = False,
        category: DocumentCategory | None = None,
        tag: str | None = None,
        search: str | None = None,
    ) -> list[DocumentSummaryResponse]:
        docs = self.docs.list_for_owner(
            family_id=ctx.family.id,
            owner_user_id=ctx.user.id,
            include_deleted=include_deleted,
            category=category.value if category else None,
            search=search,
        )
        if tag:
            target_tag = tag.strip().lower()
            docs = [d for d in docs if target_tag in (d.tags or [])]
        return [_to_summary(d) for d in docs]

    def get_quota(self, *, ctx: FamilyMembershipContext) -> StorageQuotaResponse:
        used_bytes, active_count, deleted_count = self.docs.get_usage_stats_for_user(ctx.user.id)
        return StorageQuotaResponse(
            used_bytes=used_bytes,
            quota_bytes=self.settings.default_user_storage_quota_bytes,
            active_count=active_count,
            deleted_count=deleted_count,
        )

    def get_document_detail(
        self, *, ctx: FamilyMembershipContext, document_id: uuid.UUID
    ) -> DocumentDetailResponse:
        doc, permission = self._authorize_read_document(
            ctx=ctx, document_id=document_id, require_download=False
        )
        wrap = self.docs.get_key_wrap_for_user(document_id=doc.id, user_id=ctx.user.id)
        if wrap is None:
            raise AppError(
                "No wrapped decryption key found for this user.",
                code="wrapped_key_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        summary = _to_summary(doc)
        return DocumentDetailResponse(
            **summary.model_dump(),
            my_permission=permission,
            wrapped_dek=WrappedDekEnvelopeSchema.model_validate(wrap.wrapped_dek_envelope),
        )

    def download_encrypted_bytes(
        self,
        *,
        ctx: FamilyMembershipContext,
        document_id: uuid.UUID,
        require_download: bool = True,
    ) -> tuple[Document, bytes]:
        doc, _ = self._authorize_read_document(
            ctx=ctx, document_id=document_id, require_download=require_download
        )
        if doc.deleted_at is not None:
            raise AppError(
                "Document is in Trash. Restore it before downloading.",
                code="document_in_trash",
                status_code=status.HTTP_409_CONFLICT,
            )

        ciphertext = self.storage.read_encrypted_blob(
            doc.storage_object_key,
            expected_sha256=doc.ciphertext_sha256,
        )
        self.docs.touch_last_accessed(doc)
        self.audit.record(
            user_id=ctx.user.id,
            family_id=ctx.family.id,
            action="document_downloaded" if require_download else "document_viewed",
            resource_type="document",
            resource_id=str(doc.id),
        )
        self.db.commit()
        logger.info(
            "Encrypted document downloaded",
            extra={
                "family_id": str(ctx.family.id),
                "document_id": str(doc.id),
                "user_id": str(ctx.user.id),
            },
        )
        return doc, ciphertext

    def update_metadata(
        self,
        *,
        ctx: FamilyMembershipContext,
        document_id: uuid.UUID,
        payload: DocumentMetadataUpdateRequest,
    ) -> DocumentSummaryResponse:
        doc = self._require_owned_document(ctx=ctx, document_id=document_id)
        fields_set = payload.model_fields_set

        if "title" in fields_set and payload.title is not None:
            doc.title = payload.title
        if "category" in fields_set and payload.category is not None:
            doc.category = payload.category.value
        if "tags" in fields_set and payload.tags is not None:
            doc.tags = payload.tags
        if "expiration_date" in fields_set:
            doc.expiration_date = payload.expiration_date

        self.db.add(doc)
        self.db.commit()
        self.db.refresh(doc)
        return _to_summary(doc)

    def soft_delete_document(
        self, *, ctx: FamilyMembershipContext, document_id: uuid.UUID
    ) -> DocumentSummaryResponse:
        doc = self._require_owned_document(ctx=ctx, document_id=document_id)
        if doc.deleted_at is not None:
            raise AppError(
                "Document is already in Trash.",
                code="document_already_deleted",
                status_code=status.HTTP_409_CONFLICT,
            )
        self.docs.soft_delete(doc)
        self.audit.record(
            user_id=ctx.user.id,
            family_id=ctx.family.id,
            action="document_soft_deleted",
            resource_type="document",
            resource_id=str(doc.id),
        )
        self.db.commit()
        self.db.refresh(doc)
        logger.info(
            "Document moved to trash",
            extra={"document_id": str(doc.id), "user_id": str(ctx.user.id)},
        )
        return _to_summary(doc)

    def restore_document(
        self, *, ctx: FamilyMembershipContext, document_id: uuid.UUID
    ) -> DocumentSummaryResponse:
        doc = self._require_owned_document(ctx=ctx, document_id=document_id)
        if doc.deleted_at is None:
            raise AppError(
                "Document is not in Trash.",
                code="document_not_deleted",
                status_code=status.HTTP_409_CONFLICT,
            )
        self.docs.restore(doc)
        self.audit.record(
            user_id=ctx.user.id,
            family_id=ctx.family.id,
            action="document_restored",
            resource_type="document",
            resource_id=str(doc.id),
        )
        self.db.commit()
        self.db.refresh(doc)
        logger.info(
            "Document restored from trash",
            extra={"document_id": str(doc.id), "user_id": str(ctx.user.id)},
        )
        return _to_summary(doc)

    def permanently_delete_document(
        self, *, ctx: FamilyMembershipContext, document_id: uuid.UUID
    ) -> None:
        doc = self._require_owned_document(ctx=ctx, document_id=document_id)
        object_key = doc.storage_object_key
        self.docs.delete_permanently(doc)
        self.audit.record(
            user_id=ctx.user.id,
            family_id=ctx.family.id,
            action="document_purged",
            resource_type="document",
            resource_id=str(document_id),
        )
        self.db.commit()
        self.storage.delete_blob(object_key)
        logger.info(
            "Document permanently purged",
            extra={"document_id": str(document_id), "user_id": str(ctx.user.id)},
        )

    def search_accessible_documents(
        self,
        *,
        ctx: FamilyMembershipContext,
        q: str | None = None,
        category: DocumentCategory | None = None,
        owner_scope: Literal["all", "mine", "shared"] = "all",
        owner_user_id: uuid.UUID | None = None,
        tag: str | None = None,
        uploaded_after: date | None = None,
        uploaded_before: date | None = None,
        expires_after: date | None = None,
        expires_before: date | None = None,
        expiring_within_days: int | None = None,
        sort_by: Literal[
            "created_at", "updated_at", "expiration_date", "title", "last_accessed_at"
        ] = "created_at",
        sort_dir: Literal["asc", "desc"] = "desc",
    ) -> list[AccessibleDocumentItem]:
        now = datetime.now(UTC)
        today = now.date()
        rows = self.docs.list_accessible_for_user(
            user_id=ctx.user.id, now=now, family_id=ctx.family.id
        )

        filtered: list[tuple[Document, User, Literal["owner", "view", "download"]]] = []
        search_term = q.strip().lower() if q else None
        target_tag = tag.strip().lower() if tag else None
        expiring_cutoff = (
            today + timedelta(days=expiring_within_days)
            if expiring_within_days is not None
            else None
        )

        for doc, owner, access_type in rows:
            if owner_scope == "mine" and access_type != "owner":
                continue
            if owner_scope == "shared" and access_type == "owner":
                continue
            if owner_user_id is not None and doc.owner_user_id != owner_user_id:
                continue
            if category is not None and doc.category != category.value:
                continue
            if search_term and search_term not in doc.title.lower():
                continue
            if target_tag and target_tag not in (doc.tags or []):
                continue

            created_date = ensure_utc(doc.created_at).date()
            if uploaded_after is not None and created_date < uploaded_after:
                continue
            if uploaded_before is not None and created_date > uploaded_before:
                continue

            if expires_after is not None and (
                doc.expiration_date is None or doc.expiration_date < expires_after
            ):
                continue
            if expires_before is not None and (
                doc.expiration_date is None or doc.expiration_date > expires_before
            ):
                continue
            if expiring_cutoff is not None and (
                doc.expiration_date is None or doc.expiration_date > expiring_cutoff
            ):
                continue

            filtered.append((doc, owner, access_type))

        reverse = sort_dir == "desc"

        def _sort_key(
            row: tuple[Document, User, Literal["owner", "view", "download"]],
        ) -> tuple[bool, object]:
            doc = row[0]
            if sort_by == "title":
                return (False, doc.title.lower())
            if sort_by == "expiration_date":
                # Keep nulls last in ascending and first/last consistently
                return (doc.expiration_date is None, doc.expiration_date or date.max)
            if sort_by == "last_accessed_at":
                val = ensure_utc(doc.last_accessed_at) if doc.last_accessed_at else None
                return (val is None, val or datetime.min.replace(tzinfo=UTC))
            if sort_by == "updated_at":
                return (False, ensure_utc(doc.updated_at))
            return (False, ensure_utc(doc.created_at))

        filtered.sort(key=_sort_key, reverse=reverse)
        return [_to_accessible_item(doc, owner, access) for doc, owner, access in filtered]

    def get_category_counts(self, *, ctx: FamilyMembershipContext) -> list[CategoryCountItem]:
        now = datetime.now(UTC)
        rows = self.docs.list_accessible_for_user(
            user_id=ctx.user.id, now=now, family_id=ctx.family.id
        )
        counts: dict[str, int] = {}
        for doc, _, _ in rows:
            counts[doc.category] = counts.get(doc.category, 0) + 1

        return [
            CategoryCountItem(
                value=cat,
                label=CATEGORY_LABELS[cat],
                count=counts.get(cat.value, 0),
            )
            for cat in DocumentCategory
        ]

    def get_dashboard_summary(self, *, user: User) -> DashboardSummaryResponse:
        now = datetime.now(UTC)
        cutoff_date = now.date() + timedelta(days=self.settings.expiration_reminder_days)
        rows = self.docs.list_accessible_for_user(user_id=user.id, now=now)

        owned_count = sum(1 for _, _, access in rows if access == "owner")
        shared_count = sum(1 for _, _, access in rows if access != "owner")
        used_bytes, _, _ = self.docs.get_usage_stats_for_user(user.id)

        unread_stmt = (
            select(func.count())
            .select_from(Notification)
            .where(Notification.user_id == user.id, Notification.is_read.is_(False))
        )
        unread_count = int(self.db.scalar(unread_stmt) or 0)

        recent_uploads = sorted(
            rows, key=lambda r: ensure_utc(r[0].created_at), reverse=True
        )[:5]
        accessed_rows = [r for r in rows if r[0].last_accessed_at is not None]
        recently_accessed = sorted(
            accessed_rows,
            key=lambda r: ensure_utc(r[0].last_accessed_at or r[0].created_at),
            reverse=True,
        )[:5]

        expiring_rows = [
            r
            for r in rows
            if r[0].expiration_date is not None and r[0].expiration_date <= cutoff_date
        ]
        expiring_rows.sort(key=lambda r: r[0].expiration_date or date.max)

        return DashboardSummaryResponse(
            total_owned_documents=owned_count,
            total_shared_with_me=shared_count,
            storage_used_bytes=used_bytes,
            storage_quota_bytes=self.settings.default_user_storage_quota_bytes,
            upcoming_expirations_count=len(expiring_rows),
            unread_notifications_count=unread_count,
            recent_uploads=[_to_accessible_item(d, o, a) for d, o, a in recent_uploads],
            recently_accessed=[_to_accessible_item(d, o, a) for d, o, a in recently_accessed],
            upcoming_expirations=[_to_accessible_item(d, o, a) for d, o, a in expiring_rows[:5]],
        )
