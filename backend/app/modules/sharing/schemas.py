"""Pydantic schemas for encrypted document sharing and permission management."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.modules.documents.models import DocumentCategory
from app.modules.documents.schemas import WrappedDekEnvelopeSchema
from app.modules.sharing.models import SharePermission, ShareScope


class ShareRecipientInput(BaseModel):
    """Per-recipient wrapped DEK and permission grant submitted by the document owner."""

    recipient_user_id: uuid.UUID
    permission: SharePermission = SharePermission.VIEW
    expires_at: datetime | None = None
    wrapped_dek: WrappedDekEnvelopeSchema


class ShareCreateBatchRequest(BaseModel):
    """Create or update shares for one or more selected family members (or family-wide)."""

    share_scope: ShareScope = ShareScope.MEMBER
    recipients: list[ShareRecipientInput] = Field(min_length=1, max_length=50)


class ShareUpdateRequest(BaseModel):
    """Update permission or expiration on an existing active share."""

    permission: SharePermission | None = None
    expires_at: datetime | None = None


ShareStatus = Literal["active", "expired", "revoked"]


class ShareSummaryResponse(BaseModel):
    """Share metadata visible to the document owner."""

    id: uuid.UUID
    document_id: uuid.UUID
    family_id: uuid.UUID
    recipient_user_id: uuid.UUID
    recipient_email: str
    recipient_full_name: str
    permission: SharePermission
    share_scope: ShareScope
    status: ShareStatus
    expires_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class SharedWithMeItemResponse(BaseModel):
    """Document shared with the current user across active family memberships."""

    share_id: uuid.UUID
    document_id: uuid.UUID
    family_id: uuid.UUID
    family_name: str
    owner_user_id: uuid.UUID
    owner_name: str
    owner_email: str
    title: str
    category: DocumentCategory
    tags: list[str]
    mime_type: str
    original_size_bytes: int
    ciphertext_size_bytes: int
    ciphertext_sha256: str
    encryption_version: int
    permission: SharePermission
    share_scope: ShareScope
    expires_at: datetime | None
    shared_at: datetime
