"""API routes for encrypted document sharing, permissions, and revocation."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.modules.auth.dependencies import CurrentUserDep
from app.modules.families.dependencies import FamilyMemberDep
from app.modules.sharing.schemas import (
    ShareCreateBatchRequest,
    SharedWithMeItemResponse,
    ShareSummaryResponse,
    ShareUpdateRequest,
)
from app.modules.sharing.service import SharingService

router = APIRouter(prefix="/api/v1", tags=["sharing"])

DbSessionDep = Annotated[Session, Depends(get_db)]


@router.get("/shared-with-me", response_model=list[SharedWithMeItemResponse])
def list_shared_with_me(
    current_user: CurrentUserDep,
    db: DbSessionDep,
) -> list[SharedWithMeItemResponse]:
    """List all active non-expired documents shared with the current user."""
    return SharingService(db).list_shared_with_me(user=current_user)


@router.get(
    "/families/{family_id}/documents/shared-with-me",
    response_model=list[SharedWithMeItemResponse],
)
def list_family_shared_with_me(
    ctx: FamilyMemberDep,
    db: DbSessionDep,
) -> list[SharedWithMeItemResponse]:
    """List active non-expired documents shared with the current user in a specific family."""
    return SharingService(db).list_shared_with_me(user=ctx.user, family_id=ctx.family.id)


@router.get(
    "/families/{family_id}/documents/{document_id}/shares",
    response_model=list[ShareSummaryResponse],
)
def list_document_shares(
    document_id: uuid.UUID,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
) -> list[ShareSummaryResponse]:
    """List share grants for an owned document."""
    return SharingService(db).list_document_shares(ctx=ctx, document_id=document_id)


@router.post(
    "/families/{family_id}/documents/{document_id}/shares",
    response_model=list[ShareSummaryResponse],
    status_code=status.HTTP_201_CREATED,
)
def create_or_update_shares(
    document_id: uuid.UUID,
    payload: ShareCreateBatchRequest,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
) -> list[ShareSummaryResponse]:
    """Share an owned document with selected family members or the entire family."""
    return SharingService(db).share_document(
        ctx=ctx, document_id=document_id, payload=payload
    )


@router.patch(
    "/families/{family_id}/documents/{document_id}/shares/{share_id}",
    response_model=ShareSummaryResponse,
)
def update_share(
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    payload: ShareUpdateRequest,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
) -> ShareSummaryResponse:
    """Update permission or expiration on an active share."""
    return SharingService(db).update_share(
        ctx=ctx, document_id=document_id, share_id=share_id, payload=payload
    )


@router.delete(
    "/families/{family_id}/documents/{document_id}/shares/{share_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def revoke_share(
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
) -> None:
    """Revoke a recipient's share grant and remove their wrapped DEK."""
    SharingService(db).revoke_share(ctx=ctx, document_id=document_id, share_id=share_id)


@router.post(
    "/families/{family_id}/documents/{document_id}/make-private",
    status_code=status.HTTP_204_NO_CONTENT,
)
def make_document_private(
    document_id: uuid.UUID,
    ctx: FamilyMemberDep,
    db: DbSessionDep,
) -> None:
    """Revoke all shares and remove all non-owner wrapped DEKs."""
    SharingService(db).make_private(ctx=ctx, document_id=document_id)
