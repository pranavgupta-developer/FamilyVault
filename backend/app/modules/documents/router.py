"""API routes for encrypted document storage, metadata, quotas, and lifecycle."""

import uuid
from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import AppError
from app.db.session import get_db
from app.modules.auth.dependencies import CurrentUserDep
from app.modules.documents.models import CATEGORY_LABELS, DocumentCategory
from app.modules.documents.schemas import (
    AccessibleDocumentItem,
    CategoryCountItem,
    DashboardSummaryResponse,
    DocumentCategoryOption,
    DocumentDetailResponse,
    DocumentMetadataUpdateRequest,
    DocumentSummaryResponse,
    DocumentUploadMetadata,
    StorageQuotaResponse,
)
from app.modules.documents.service import DocumentService
from app.modules.families.dependencies import (
    FamilyMemberDep,
    FamilyMembershipContext,
    require_family_roles,
)
from app.modules.families.models import FamilyRole

router = APIRouter(prefix="/api/v1", tags=["documents"])

DbSessionDep = Annotated[Session, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings)]
FamilyUploadDep = Annotated[
    FamilyMembershipContext,
    Depends(require_family_roles(FamilyRole.ADMIN, FamilyRole.MEMBER)),
]


@router.get("/documents/categories", response_model=list[DocumentCategoryOption])
def list_document_categories() -> list[DocumentCategoryOption]:
    """Return all supported family document categories."""
    return [
        DocumentCategoryOption(value=cat, label=CATEGORY_LABELS[cat])
        for cat in DocumentCategory
    ]


@router.post(
    "/families/{family_id}/documents",
    response_model=DocumentSummaryResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_document(
    ctx: FamilyUploadDep,
    db: DbSessionDep,
    settings: SettingsDep,
    file: Annotated[UploadFile, File(...)],
    metadata: Annotated[str, Form(...)],
) -> DocumentSummaryResponse:
    """Upload a client-encrypted FVENC01 document blob with metadata and wrapped DEK."""
    try:
        parsed_metadata = DocumentUploadMetadata.model_validate_json(metadata)
    except ValidationError as exc:
        raise AppError(
            f"Invalid document metadata: {exc.errors()[0]['msg']}",
            code="invalid_document_metadata",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        ) from exc

    max_read = settings.max_upload_size_bytes + 1
    encrypted_bytes = await file.read(max_read)
    return DocumentService(db, settings).upload_encrypted_document(
        ctx=ctx,
        metadata=parsed_metadata,
        encrypted_bytes=encrypted_bytes,
    )


@router.get("/families/{family_id}/documents", response_model=list[DocumentSummaryResponse])
def list_documents(
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
    include_deleted: bool = False,
    category: DocumentCategory | None = None,
    tag: Annotated[str | None, Query(max_length=40)] = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
) -> list[DocumentSummaryResponse]:
    """List the caller's encrypted documents inside a family workspace."""
    return DocumentService(db, settings).list_documents(
        ctx=ctx,
        include_deleted=include_deleted,
        category=category,
        tag=tag,
        search=q,
    )


@router.get("/families/{family_id}/documents/quota", response_model=StorageQuotaResponse)
def get_storage_quota(
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> StorageQuotaResponse:
    """Return storage consumption and quota information for the current user."""
    return DocumentService(db, settings).get_quota(ctx=ctx)


@router.get("/families/{family_id}/documents/search", response_model=list[AccessibleDocumentItem])
def search_documents(
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
    q: Annotated[str | None, Query(max_length=100)] = None,
    category: DocumentCategory | None = None,
    owner_scope: Literal["all", "mine", "shared"] = "all",
    owner_user_id: uuid.UUID | None = None,
    tag: Annotated[str | None, Query(max_length=40)] = None,
    uploaded_after: date | None = None,
    uploaded_before: date | None = None,
    expires_after: date | None = None,
    expires_before: date | None = None,
    expiring_within_days: Annotated[int | None, Query(ge=0, le=3650)] = None,
    sort_by: Literal[
        "created_at", "updated_at", "expiration_date", "title", "last_accessed_at"
    ] = "created_at",
    sort_dir: Literal["asc", "desc"] = "desc",
) -> list[AccessibleDocumentItem]:
    """Search, filter, and sort accessible owned and shared documents by metadata."""
    return DocumentService(db, settings).search_accessible_documents(
        ctx=ctx,
        q=q,
        category=category,
        owner_scope=owner_scope,
        owner_user_id=owner_user_id,
        tag=tag,
        uploaded_after=uploaded_after,
        uploaded_before=uploaded_before,
        expires_after=expires_after,
        expires_before=expires_before,
        expiring_within_days=expiring_within_days,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )


@router.get(
    "/families/{family_id}/documents/categories/summary",
    response_model=list[CategoryCountItem],
)
def get_category_summary(
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> list[CategoryCountItem]:
    """Return document counts per category across accessible owned and shared documents."""
    return DocumentService(db, settings).get_category_counts(ctx=ctx)


@router.get("/dashboard/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    current_user: CurrentUserDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> DashboardSummaryResponse:
    """Return user-scoped dashboard statistics without leaking unauthorized documents."""
    return DocumentService(db, settings).get_dashboard_summary(user=current_user)


@router.get("/families/{family_id}/documents/{document_id}", response_model=DocumentDetailResponse)
def get_document_detail(
    document_id: uuid.UUID,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> DocumentDetailResponse:
    """Return document metadata and the caller's wrapped DEK envelope."""
    return DocumentService(db, settings).get_document_detail(ctx=ctx, document_id=document_id)


@router.get("/families/{family_id}/documents/{document_id}/download")
def download_encrypted_document(
    document_id: uuid.UUID,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> Response:
    """Stream raw encrypted ciphertext bytes for owners or recipients with download permission."""
    doc, ciphertext = DocumentService(db, settings).download_encrypted_bytes(
        ctx=ctx, document_id=document_id, require_download=True
    )
    return Response(
        content=ciphertext,
        media_type="application/octet-stream",
        headers={
            "X-Ciphertext-SHA256": doc.ciphertext_sha256,
            "Content-Disposition": f'attachment; filename="{doc.id}.fvenc"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/families/{family_id}/documents/{document_id}/view")
def view_encrypted_document(
    document_id: uuid.UUID,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> Response:
    """Stream encrypted ciphertext bytes for authorized in-browser viewing (view or download)."""
    doc, ciphertext = DocumentService(db, settings).download_encrypted_bytes(
        ctx=ctx, document_id=document_id, require_download=False
    )
    return Response(
        content=ciphertext,
        media_type="application/octet-stream",
        headers={
            "X-Ciphertext-SHA256": doc.ciphertext_sha256,
            "Cache-Control": "no-store",
        },
    )


@router.patch(
    "/families/{family_id}/documents/{document_id}",
    response_model=DocumentSummaryResponse,
)
def update_document_metadata(
    document_id: uuid.UUID,
    payload: DocumentMetadataUpdateRequest,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> DocumentSummaryResponse:
    """Rename or update category, tags, or expiration date for an owned document."""
    return DocumentService(db, settings).update_metadata(
        ctx=ctx, document_id=document_id, payload=payload
    )


@router.delete(
    "/families/{family_id}/documents/{document_id}",
    response_model=DocumentSummaryResponse,
)
def soft_delete_document(
    document_id: uuid.UUID,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> DocumentSummaryResponse:
    """Move an owned document to Trash (soft delete)."""
    return DocumentService(db, settings).soft_delete_document(ctx=ctx, document_id=document_id)


@router.post(
    "/families/{family_id}/documents/{document_id}/restore",
    response_model=DocumentSummaryResponse,
)
def restore_document(
    document_id: uuid.UUID,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> DocumentSummaryResponse:
    """Restore an owned document from Trash."""
    return DocumentService(db, settings).restore_document(ctx=ctx, document_id=document_id)


@router.delete(
    "/families/{family_id}/documents/{document_id}/permanent",
    status_code=status.HTTP_204_NO_CONTENT,
)
def permanently_delete_document(
    document_id: uuid.UUID,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> None:
    """Permanently purge an owned document's metadata and encrypted blob from storage."""
    DocumentService(db, settings).permanently_delete_document(
        ctx=ctx, document_id=document_id
    )
