"""Document metadata and per-recipient wrapped DEK ORM models."""

import uuid
from datetime import date, datetime
from enum import StrEnum

from sqlalchemy import (
    JSON,
    BigInteger,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.modules.users.models import utc_now


class DocumentCategory(StrEnum):
    """Supported family document categories."""

    AADHAAR_CARD = "aadhaar_card"
    PAN_CARD = "pan_card"
    PASSPORT = "passport"
    DRIVING_LICENCE = "driving_licence"
    VOTER_ID = "voter_id"
    BIRTH_CERTIFICATE = "birth_certificate"
    EDUCATIONAL_CERTIFICATE = "educational_certificate"
    MEDICAL_RECORD = "medical_record"
    INSURANCE_DOCUMENT = "insurance_document"
    BANK_DOCUMENT = "bank_document"
    PROPERTY_DOCUMENT = "property_document"
    VEHICLE_DOCUMENT = "vehicle_document"
    EMPLOYMENT_RECORD = "employment_record"
    OTHER = "other"


CATEGORY_LABELS: dict[DocumentCategory, str] = {
    DocumentCategory.AADHAAR_CARD: "Aadhaar Card",
    DocumentCategory.PAN_CARD: "PAN Card",
    DocumentCategory.PASSPORT: "Passport",
    DocumentCategory.DRIVING_LICENCE: "Driving Licence",
    DocumentCategory.VOTER_ID: "Voter ID Card",
    DocumentCategory.BIRTH_CERTIFICATE: "Birth Certificate",
    DocumentCategory.EDUCATIONAL_CERTIFICATE: "Educational Certificate",
    DocumentCategory.MEDICAL_RECORD: "Medical Record",
    DocumentCategory.INSURANCE_DOCUMENT: "Insurance Document",
    DocumentCategory.BANK_DOCUMENT: "Bank Document",
    DocumentCategory.PROPERTY_DOCUMENT: "Property Document",
    DocumentCategory.VEHICLE_DOCUMENT: "Vehicle Document",
    DocumentCategory.EMPLOYMENT_RECORD: "Employment Record",
    DocumentCategory.OTHER: "Other Family Document",
}


class Document(Base):
    """Encrypted document metadata; file contents remain ciphertext in object storage."""

    __tablename__ = "documents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    family_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("families.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(50), index=True, nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    mime_type: Mapped[str] = mapped_column(String(100), nullable=False)
    original_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ciphertext_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ciphertext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    plaintext_fingerprint: Mapped[str | None] = mapped_column(
        String(64), index=True, nullable=True
    )
    storage_object_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    encryption_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    cipher_algorithm: Mapped[str] = mapped_column(
        String(32), default="AES-256-GCM", nullable=False
    )
    expiration_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    last_accessed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), index=True, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )


class DocumentKeyWrap(Base):
    """Per-user client-wrapped DEK envelope; the server never sees the plaintext DEK."""

    __tablename__ = "document_key_wraps"
    __table_args__ = (UniqueConstraint("document_id", "user_id"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    document_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("documents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    wrapped_dek_envelope: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
