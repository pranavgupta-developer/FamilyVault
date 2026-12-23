"""Family workspace, invitation, and role management API routes."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.modules.auth.dependencies import CurrentUserDep
from app.modules.families.dependencies import FamilyAdminDep, FamilyMemberDep
from app.modules.families.schemas import (
    FamilyCreateRequest,
    FamilyMemberResponse,
    FamilyResponse,
    InvitationAcceptRequest,
    InvitationCreatedResponse,
    InvitationCreateRequest,
    InvitationPreviewResponse,
    InvitationSummaryResponse,
    MemberRoleUpdateRequest,
)
from app.modules.families.service import FamilyService

router = APIRouter(prefix="/api/v1", tags=["families"])

DbSessionDep = Annotated[Session, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings)]


@router.post("/families", response_model=FamilyResponse, status_code=status.HTTP_201_CREATED)
def create_family(
    payload: FamilyCreateRequest,
    current_user: CurrentUserDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> FamilyResponse:
    """Create a new family workspace and assign the creator as administrator."""
    return FamilyService(db, settings).create_family(user=current_user, name=payload.name)


@router.get("/families", response_model=list[FamilyResponse])
def list_my_families(
    current_user: CurrentUserDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> list[FamilyResponse]:
    """List only the family workspaces where the current user is an active member."""
    return FamilyService(db, settings).list_my_families(user=current_user)


@router.get("/families/{family_id}", response_model=FamilyResponse)
def get_family(
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> FamilyResponse:
    """Retrieve metadata for a family workspace the current user belongs to."""
    return FamilyService(db, settings).get_family(ctx=ctx)


@router.get("/families/{family_id}/members", response_model=list[FamilyMemberResponse])
def list_family_members(
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> list[FamilyMemberResponse]:
    """List active members of a family workspace."""
    return FamilyService(db, settings).list_members(ctx=ctx)


@router.post(
    "/families/{family_id}/invitations",
    response_model=InvitationCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_invitation(
    payload: InvitationCreateRequest,
    ctx: FamilyAdminDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> InvitationCreatedResponse:
    """Invite an email address to join the family (administrator only)."""
    return FamilyService(db, settings).create_invitation(
        ctx=ctx,
        invitee_email=str(payload.email),
        role=payload.role,
    )


@router.get("/families/{family_id}/invitations", response_model=list[InvitationSummaryResponse])
def list_invitations(
    ctx: FamilyAdminDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> list[InvitationSummaryResponse]:
    """List invitations for the family (administrator only)."""
    return FamilyService(db, settings).list_invitations(ctx=ctx)


@router.delete(
    "/families/{family_id}/invitations/{invitation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def revoke_invitation(
    invitation_id: uuid.UUID,
    ctx: FamilyAdminDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> None:
    """Revoke a pending family invitation (administrator only)."""
    FamilyService(db, settings).revoke_invitation(ctx=ctx, invitation_id=invitation_id)


@router.get("/invitations/preview", response_model=InvitationPreviewResponse)
def preview_invitation(
    token: Annotated[str, Query(min_length=16, max_length=256)],
    db: DbSessionDep,
    settings: SettingsDep,
) -> InvitationPreviewResponse:
    """Return safe invitation details for registration/acceptance UI."""
    return FamilyService(db, settings).preview_invitation(token=token)


@router.post("/invitations/accept", response_model=FamilyResponse)
def accept_invitation(
    payload: InvitationAcceptRequest,
    current_user: CurrentUserDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> FamilyResponse:
    """Accept an invitation for an existing signed-in user whose email matches."""
    return FamilyService(db, settings).accept_invitation(
        user=current_user,
        token=payload.token,
    )


@router.patch(
    "/families/{family_id}/members/{member_user_id}/role",
    response_model=FamilyMemberResponse,
)
def update_member_role(
    member_user_id: uuid.UUID,
    payload: MemberRoleUpdateRequest,
    ctx: FamilyAdminDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> FamilyMemberResponse:
    """Update a family member's role (administrator only)."""
    return FamilyService(db, settings).update_member_role(
        ctx=ctx,
        target_user_id=member_user_id,
        new_role=payload.role,
    )


@router.delete(
    "/families/{family_id}/members/{member_user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def remove_member(
    member_user_id: uuid.UUID,
    ctx: FamilyAdminDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> None:
    """Remove a member from the family workspace (administrator only)."""
    FamilyService(db, settings).remove_member(ctx=ctx, target_user_id=member_user_id)


@router.post("/families/{family_id}/leave", status_code=status.HTTP_204_NO_CONTENT)
def leave_family(
    ctx: FamilyMemberDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> None:
    """Allow an active member to leave a family (blocked if last active admin)."""
    FamilyService(db, settings).remove_member(ctx=ctx, target_user_id=ctx.user.id)
