"""Business logic for recipient key wrapping, sharing permissions, expiration, and revocation."""

import logging
import uuid
from datetime import UTC, datetime

from fastapi import status
from sqlalchemy.orm import Session

from app.core.exceptions import AppError
from app.core.security import ensure_utc
from app.modules.audit.repository import AuditRepository
from app.modules.documents.models import Document, DocumentCategory
from app.modules.documents.repository import DocumentRepository
from app.modules.families.dependencies import FamilyMembershipContext
from app.modules.families.repository import FamilyRepository
from app.modules.sharing.models import DocumentShare, SharePermission, ShareScope
from app.modules.sharing.repository import SharingRepository
from app.modules.sharing.schemas import (
    ShareCreateBatchRequest,
    SharedWithMeItemResponse,
    ShareStatus,
    ShareSummaryResponse,
    ShareUpdateRequest,
)
from app.modules.users.models import User

logger = logging.getLogger(__name__)


def _derive_share_status(share: DocumentShare, now: datetime) -> ShareStatus:
    if share.revoked_at is not None:
        return "revoked"
    if share.expires_at is not None and ensure_utc(share.expires_at) <= now:
        return "expired"
    return "active"


class SharingService:
    """Enforces owner-only share management, family recipient validation, and revocation."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.docs = DocumentRepository(db)
        self.families = FamilyRepository(db)
        self.shares = SharingRepository(db)
        self.audit = AuditRepository(db)

    def _require_owned_active_document(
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
                "Only the document owner can manage sharing.",
                code="share_owner_required",
                status_code=status.HTTP_403_FORBIDDEN,
            )
        if doc.deleted_at is not None:
            raise AppError(
                "Cannot share a document that is in Trash.",
                code="document_in_trash",
                status_code=status.HTTP_409_CONFLICT,
            )
        return doc

    def share_document(
        self,
        *,
        ctx: FamilyMembershipContext,
        document_id: uuid.UUID,
        payload: ShareCreateBatchRequest,
    ) -> list[ShareSummaryResponse]:
        doc = self._require_owned_active_document(ctx=ctx, document_id=document_id)
        now = datetime.now(UTC)

        created_or_updated: list[DocumentShare] = []
        for item in payload.recipients:
            if item.recipient_user_id == ctx.user.id:
                raise AppError(
                    "Cannot create a share grant for the document owner.",
                    code="cannot_share_with_self",
                    status_code=status.HTTP_400_BAD_REQUEST,
                )
            if item.expires_at is not None and ensure_utc(item.expires_at) <= now:
                raise AppError(
                    "Share expiration must be in the future.",
                    code="invalid_share_expiration",
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                )

            recipient_membership = self.families.get_active_membership(
                family_id=ctx.family.id,
                user_id=item.recipient_user_id,
            )
            if recipient_membership is None:
                raise AppError(
                    "Recipient must be an active member of this family.",
                    code="recipient_not_in_family",
                    status_code=status.HTTP_400_BAD_REQUEST,
                )

            share = self.shares.upsert_share(
                document_id=doc.id,
                family_id=ctx.family.id,
                shared_by_user_id=ctx.user.id,
                recipient_user_id=item.recipient_user_id,
                permission=item.permission.value,
                share_scope=payload.share_scope.value,
                expires_at=item.expires_at,
            )
            self.docs.upsert_key_wrap(
                document_id=doc.id,
                user_id=item.recipient_user_id,
                wrapped_dek_envelope=item.wrapped_dek.model_dump(),
            )
            created_or_updated.append(share)

        self.audit.record(
            user_id=ctx.user.id,
            family_id=ctx.family.id,
            action="share_granted",
            resource_type="document",
            resource_id=str(doc.id),
            details={
                "recipient_count": len(created_or_updated),
                "scope": payload.share_scope.value,
            },
        )
        self.db.commit()
        logger.info(
            "Document shares granted",
            extra={
                "document_id": str(doc.id),
                "family_id": str(ctx.family.id),
                "recipient_count": len(created_or_updated),
                "share_scope": payload.share_scope.value,
            },
        )
        return self.list_document_shares(ctx=ctx, document_id=doc.id)

    def list_document_shares(
        self, *, ctx: FamilyMembershipContext, document_id: uuid.UUID
    ) -> list[ShareSummaryResponse]:
        doc = self.docs.get_by_id_in_family(document_id=document_id, family_id=ctx.family.id)
        if doc is None:
            raise AppError(
                "Document not found.",
                code="document_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        if doc.owner_user_id != ctx.user.id:
            raise AppError(
                "Only the document owner can inspect share grants.",
                code="share_owner_required",
                status_code=status.HTTP_403_FORBIDDEN,
            )

        now = datetime.now(UTC)
        rows = self.shares.list_for_document(doc.id)
        return [
            ShareSummaryResponse(
                id=share.id,
                document_id=share.document_id,
                family_id=share.family_id,
                recipient_user_id=share.recipient_user_id,
                recipient_email=recipient.email,
                recipient_full_name=recipient.full_name,
                permission=SharePermission(share.permission),
                share_scope=ShareScope(share.share_scope),
                status=_derive_share_status(share, now),
                expires_at=share.expires_at,
                revoked_at=share.revoked_at,
                created_at=share.created_at,
            )
            for share, recipient in rows
        ]

    def update_share(
        self,
        *,
        ctx: FamilyMembershipContext,
        document_id: uuid.UUID,
        share_id: uuid.UUID,
        payload: ShareUpdateRequest,
    ) -> ShareSummaryResponse:
        doc = self._require_owned_active_document(ctx=ctx, document_id=document_id)
        share = self.shares.get_by_id_in_document(share_id=share_id, document_id=doc.id)
        if share is None:
            raise AppError(
                "Share record not found.",
                code="share_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        if share.revoked_at is not None:
            raise AppError(
                "Cannot update a revoked share. Create a new share instead.",
                code="share_already_revoked",
                status_code=status.HTTP_409_CONFLICT,
            )

        fields_set = payload.model_fields_set
        if "permission" in fields_set and payload.permission is not None:
            share.permission = payload.permission.value
        if "expires_at" in fields_set:
            if payload.expires_at is not None and ensure_utc(payload.expires_at) <= datetime.now(
                UTC
            ):
                raise AppError(
                    "Share expiration must be in the future.",
                    code="invalid_share_expiration",
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                )
            share.expires_at = payload.expires_at

        self.db.add(share)
        self.db.commit()
        self.db.refresh(share)

        all_shares = self.list_document_shares(ctx=ctx, document_id=doc.id)
        for summary in all_shares:
            if summary.id == share.id:
                return summary
        raise AppError("Share not found.", code="share_not_found", status_code=404)

    def revoke_share(
        self, *, ctx: FamilyMembershipContext, document_id: uuid.UUID, share_id: uuid.UUID
    ) -> None:
        doc = self.docs.get_by_id_in_family(document_id=document_id, family_id=ctx.family.id)
        if doc is None:
            raise AppError(
                "Document not found.",
                code="document_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        if doc.owner_user_id != ctx.user.id:
            raise AppError(
                "Only the document owner can revoke sharing.",
                code="share_owner_required",
                status_code=status.HTTP_403_FORBIDDEN,
            )

        share = self.shares.get_by_id_in_document(share_id=share_id, document_id=doc.id)
        if share is None:
            raise AppError(
                "Share record not found.",
                code="share_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        self.shares.revoke(share)
        self.docs.delete_key_wrap_for_user(
            document_id=doc.id,
            user_id=share.recipient_user_id,
        )
        self.audit.record(
            user_id=ctx.user.id,
            family_id=ctx.family.id,
            action="share_revoked",
            resource_type="share",
            resource_id=str(share.id),
            details={"document_id": str(doc.id), "recipient_user_id": str(share.recipient_user_id)},
        )
        self.db.commit()
        logger.info(
            "Document share revoked and recipient wrapped DEK removed",
            extra={
                "document_id": str(doc.id),
                "share_id": str(share.id),
                "recipient_user_id": str(share.recipient_user_id),
            },
        )

    def make_private(self, *, ctx: FamilyMembershipContext, document_id: uuid.UUID) -> None:
        doc = self.docs.get_by_id_in_family(document_id=document_id, family_id=ctx.family.id)
        if doc is None:
            raise AppError(
                "Document not found.",
                code="document_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        if doc.owner_user_id != ctx.user.id:
            raise AppError(
                "Only the document owner can make a document private.",
                code="share_owner_required",
                status_code=status.HTTP_403_FORBIDDEN,
            )

        revoked = self.shares.revoke_all_for_document(doc.id)
        self.docs.delete_non_owner_key_wraps(document_id=doc.id, owner_user_id=doc.owner_user_id)
        self.audit.record(
            user_id=ctx.user.id,
            family_id=ctx.family.id,
            action="document_made_private",
            resource_type="document",
            resource_id=str(doc.id),
            details={"revoked_count": len(revoked)},
        )
        self.db.commit()
        logger.info(
            "All document shares revoked (made private)",
            extra={"document_id": str(doc.id), "revoked_count": len(revoked)},
        )

    def list_shared_with_me(
        self, *, user: User, family_id: uuid.UUID | None = None
    ) -> list[SharedWithMeItemResponse]:
        now = datetime.now(UTC)
        rows = self.shares.list_shared_with_user(user_id=user.id, now=now, family_id=family_id)
        return [
            SharedWithMeItemResponse(
                share_id=share.id,
                document_id=doc.id,
                family_id=family.id,
                family_name=family.name,
                owner_user_id=owner.id,
                owner_name=owner.full_name,
                owner_email=owner.email,
                title=doc.title,
                category=DocumentCategory(doc.category),
                tags=list(doc.tags or []),
                mime_type=doc.mime_type,
                original_size_bytes=doc.original_size_bytes,
                ciphertext_size_bytes=doc.ciphertext_size_bytes,
                ciphertext_sha256=doc.ciphertext_sha256,
                encryption_version=doc.encryption_version,
                permission=SharePermission(share.permission),
                share_scope=ShareScope(share.share_scope),
                expires_at=share.expires_at,
                shared_at=share.updated_at,
            )
            for share, doc, family, owner in rows
        ]
