"""User profile business logic."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.families.models import Family, FamilyMembership, MembershipStatus
from app.modules.users.models import User
from app.modules.users.repository import UserRepository
from app.modules.users.schemas import (
    UserFamilyMembershipSummary,
    UserProfileResponse,
    UserSummary,
)


class UserService:
    """Service layer for user profile retrieval and updates."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.users = UserRepository(db)

    def get_profile(self, user: User) -> UserProfileResponse:
        stmt = (
            select(FamilyMembership, Family)
            .join(Family, FamilyMembership.family_id == Family.id)
            .where(
                FamilyMembership.user_id == user.id,
                FamilyMembership.status == MembershipStatus.ACTIVE.value,
            )
            .order_by(Family.created_at.asc())
        )
        rows = self.db.execute(stmt).all()
        families = [
            UserFamilyMembershipSummary(
                family_id=family.id,
                family_name=family.name,
                role=membership.role,
                joined_at=membership.joined_at,
            )
            for membership, family in rows
        ]
        return UserProfileResponse(
            user=UserSummary.model_validate(user),
            families=families,
        )

    def update_profile(self, user: User, *, full_name: str) -> UserSummary:
        updated = self.users.update_full_name(user, full_name)
        self.db.commit()
        self.db.refresh(updated)
        return UserSummary.model_validate(updated)
