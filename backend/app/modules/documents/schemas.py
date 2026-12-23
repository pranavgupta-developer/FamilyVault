"""Pydantic schemas for encrypted document uploads, metadata, and storage quotas."""

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.modules.documents.models import DocumentCategory

AllowedMimeType = Literal["application/pdf", "image/jpeg", "image/png"]


def _normalize_tags(raw_tags: list[str]) -> list[str]:
    if len(raw_tags) > 20:
        raise ValueError("A document can have at most 20 tags.")
    normalized: list[str] = []
    seen: set[str] = set()
    for tag in raw_tags:
        clean = tag.strip().lower()
        if not clean:
            continue
        if len(clean) > 40:
            raise ValueError("Each tag must be at most 40 characters.")
        if clean not in seen:
            seen.add(clean)
            normalized.append(clean)
    return normalized


class WrappedDekEnvelopeSchema(BaseModel):
    """Client-wrapped DEK envelope created via Ephemeral ECDH P-256 + HKDF + AES-GCM."""

    version: Literal[1]
    alg: Literal["ECDH-P256-HKDF-SHA256-AES256GCM"]
    ephemeralPublicKeySpkiB64: str = Field(min_length=32, max_length=2048)
    salt: str = Field(min_length=16, max_length=128)
    iv: str = Field(min_length=16, max_length=64)
    wrappedDek: str = Field(min_length=32, max_length=512)
    recipientKeyVersion: int = Field(ge=1, le=10000)


class DocumentUploadMetadata(BaseModel):
    """Metadata and owner-wrapped DEK uploaded alongside an encrypted document blob."""

    document_id: uuid.UUID
    title: str = Field(min_length=1, max_length=200)
    category: DocumentCategory
    tags: list[str] = Field(default_factory=list)
    mime_type: AllowedMimeType
    original_size_bytes: int = Field(ge=1, le=50_000_000)
    ciphertext_sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    plaintext_fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    expiration_date: date | None = None
    wrapped_dek: WrappedDekEnvelopeSchema

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Document title must not be blank.")
        if any(ord(ch) < 32 for ch in cleaned):
            raise ValueError("Document title cannot contain control characters.")
        return cleaned

    @field_validator("tags")
    @classmethod
    def clean_tags(cls, value: list[str]) -> list[str]:
        return _normalize_tags(value)


class DocumentMetadataUpdateRequest(BaseModel):
    """Editable searchable metadata fields for a document."""

    title: str | None = Field(default=None, min_length=1, max_length=200)
    category: DocumentCategory | None = None
    tags: list[str] | None = None
    expiration_date: date | None = None

    @field_validator("title")
    @classmethod
    def clean_optional_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Document title must not be blank.")
        return cleaned

    @field_validator("tags")
    @classmethod
    def clean_optional_tags(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return _normalize_tags(value)


class DocumentCategoryOption(BaseModel):
    """Supported category key and human-readable label."""

    value: DocumentCategory
    label: str


class DocumentSummaryResponse(BaseModel):
    """Document metadata returned in list and update responses."""

    id: uuid.UUID
    family_id: uuid.UUID
    owner_user_id: uuid.UUID
    title: str
    category: DocumentCategory
    tags: list[str]
    mime_type: str
    original_size_bytes: int
    ciphertext_size_bytes: int
    ciphertext_sha256: str
    plaintext_fingerprint: str | None = None
    encryption_version: int
    cipher_algorithm: str
    expiration_date: date | None
    last_accessed_at: datetime | None = None
    deleted_at: datetime | None
    created_at: datetime
    updated_at: datetime


class DocumentDetailResponse(DocumentSummaryResponse):
    """Detailed document metadata including the caller's wrapped DEK envelope."""

    my_permission: Literal["owner", "view", "download"] = "owner"
    wrapped_dek: WrappedDekEnvelopeSchema


class StorageQuotaResponse(BaseModel):
    """Per-user storage consumption and quota summary inside a family."""

    used_bytes: int
    quota_bytes: int
    active_count: int
    deleted_count: int


class AccessibleDocumentItem(DocumentSummaryResponse):
    """Document metadata enriched with owner identity and caller access level."""

    owner_name: str
    owner_email: str
    access_type: Literal["owner", "view", "download"]


class CategoryCountItem(BaseModel):
    """Document category paired with count of accessible documents."""

    value: DocumentCategory
    label: str
    count: int


class DashboardSummaryResponse(BaseModel):
    """Privacy-preserving dashboard metrics strictly scoped to authorized documents."""

    total_owned_documents: int
    total_shared_with_me: int
    storage_used_bytes: int
    storage_quota_bytes: int
    upcoming_expirations_count: int
    unread_notifications_count: int
    recent_uploads: list[AccessibleDocumentItem]
    recently_accessed: list[AccessibleDocumentItem]
    upcoming_expirations: list[AccessibleDocumentItem]
