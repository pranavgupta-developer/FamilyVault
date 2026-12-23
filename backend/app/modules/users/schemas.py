"""Pydantic schemas for user profiles."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserSummary(BaseModel):
    """Public-safe representation of a user account."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str
    is_active: bool
    mfa_enabled: bool = False
    created_at: datetime


class UserFamilyMembershipSummary(BaseModel):
    """Summary of a family the current user belongs to."""

    family_id: uuid.UUID
    family_name: str
    role: str
    joined_at: datetime


class UserProfileResponse(BaseModel):
    """Current user's profile and active family memberships."""

    user: UserSummary
    families: list[UserFamilyMembershipSummary]


class UserUpdateRequest(BaseModel):
    """Allowed profile update fields."""

    full_name: str = Field(min_length=2, max_length=120)
