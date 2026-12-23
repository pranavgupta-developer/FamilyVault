"""Pydantic schemas for family workspaces, invitations, and role management."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field

from app.modules.families.models import FamilyRole


class FamilyCreateRequest(BaseModel):
    """Request payload to create a new family workspace."""

    name: str = Field(min_length=2, max_length=120)


class FamilyResponse(BaseModel):
    """Family workspace metadata scoped to the current user's membership."""

    id: uuid.UUID
    name: str
    my_role: FamilyRole
    created_at: datetime


class FamilyMemberResponse(BaseModel):
    """Active family member details."""

    user_id: uuid.UUID
    email: EmailStr
    full_name: str
    role: FamilyRole
    joined_at: datetime


class MemberRoleUpdateRequest(BaseModel):
    """Admin request to change a member's family role."""

    role: FamilyRole


class InvitationCreateRequest(BaseModel):
    """Admin request to invite a family member by email."""

    email: EmailStr
    role: FamilyRole = FamilyRole.MEMBER


InvitationStatus = Literal["pending", "accepted", "revoked", "expired"]


class InvitationSummaryResponse(BaseModel):
    """Non-secret invitation metadata shown to family administrators."""

    id: uuid.UUID
    family_id: uuid.UUID
    invitee_email: EmailStr
    role: FamilyRole
    status: InvitationStatus
    expires_at: datetime
    created_at: datetime


class InvitationCreatedResponse(InvitationSummaryResponse):
    """Returned once upon creation so the admin can deliver the invite link/token."""

    invite_token: str


class InvitationPreviewResponse(BaseModel):
    """Safe invitation preview used on the registration/acceptance page."""

    family_id: uuid.UUID
    family_name: str
    invitee_email: EmailStr
    role: FamilyRole
    status: InvitationStatus
    expires_at: datetime


class InvitationAcceptRequest(BaseModel):
    """Payload to accept a family invitation as an authenticated user."""

    token: str = Field(min_length=16, max_length=256)
