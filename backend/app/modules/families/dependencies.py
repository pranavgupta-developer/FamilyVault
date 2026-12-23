"""Family membership validation and role-based authorization dependencies."""

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, status
from sqlalchemy.orm import Session

from app.core.exceptions import AppError
from app.db.session import get_db
from app.modules.auth.dependencies import CurrentUserDep
from app.modules.families.models import Family, FamilyMembership, FamilyRole
from app.modules.families.repository import FamilyRepository
from app.modules.users.models import User


@dataclass(frozen=True)
class FamilyMembershipContext:
    """Verified family workspace + active membership + authenticated user."""

    family: Family
    membership: FamilyMembership
    user: User


def get_family_member_context(
    family_id: uuid.UUID,
    current_user: CurrentUserDep,
    db: Annotated[Session, Depends(get_db)],
) -> FamilyMembershipContext:
    """Validate that the current user is an active member of the requested family."""
    repo = FamilyRepository(db)
    membership = repo.get_active_membership(family_id=family_id, user_id=current_user.id)
    if membership is None:
        raise AppError(
            "You do not have access to this family workspace.",
            code="family_access_denied",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    family = repo.get_by_id(family_id)
    if family is None:
        raise AppError(
            "Family workspace not found.",
            code="family_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    return FamilyMembershipContext(family=family, membership=membership, user=current_user)


def require_family_roles(
    *allowed_roles: FamilyRole,
) -> Callable[[FamilyMembershipContext], FamilyMembershipContext]:
    """Build a FastAPI dependency enforcing specific family roles."""
    allowed_values = {role.value for role in allowed_roles}

    def _checker(
        ctx: Annotated[FamilyMembershipContext, Depends(get_family_member_context)],
    ) -> FamilyMembershipContext:
        if ctx.membership.role not in allowed_values:
            raise AppError(
                "You do not have permission to perform this action in the family.",
                code="insufficient_family_role",
                status_code=status.HTTP_403_FORBIDDEN,
            )
        return ctx

    return _checker


FamilyMemberDep = Annotated[FamilyMembershipContext, Depends(get_family_member_context)]
FamilyAdminDep = Annotated[
    FamilyMembershipContext,
    Depends(require_family_roles(FamilyRole.ADMIN)),
]
