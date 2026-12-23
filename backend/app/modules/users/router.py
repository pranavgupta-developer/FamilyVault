"""User profile API routes."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.modules.auth.dependencies import CurrentUserDep
from app.modules.users.schemas import UserProfileResponse, UserSummary, UserUpdateRequest
from app.modules.users.service import UserService

router = APIRouter(prefix="/api/v1/users", tags=["users"])

DbSessionDep = Annotated[Session, Depends(get_db)]


@router.get("/me", response_model=UserProfileResponse)
def get_me(current_user: CurrentUserDep, db: DbSessionDep) -> UserProfileResponse:
    """Return the authenticated user's profile and active family memberships."""
    return UserService(db).get_profile(current_user)


@router.patch("/me", response_model=UserSummary)
def update_me(
    payload: UserUpdateRequest,
    current_user: CurrentUserDep,
    db: DbSessionDep,
) -> UserSummary:
    """Update the authenticated user's display name."""
    return UserService(db).update_profile(current_user, full_name=payload.full_name)
