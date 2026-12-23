"""Family, membership, and invitation database repositories."""

import uuid
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import normalize_email
from app.modules.families.models import (
    Family,
    FamilyInvitation,
    FamilyMembership,
    FamilyRole,
    MembershipStatus,
)
from app.modules.users.models import User, utc_now


class FamilyRepository:
    """Encapsulates SQL queries for families and memberships."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create_family(self, *, name: str, created_by_user_id: uuid.UUID) -> Family:
        family = Family(name=name.strip(), created_by_user_id=created_by_user_id)
        self.db.add(family)
        self.db.flush()
        return family

    def get_by_id(self, family_id: uuid.UUID) -> Family | None:
        return self.db.get(Family, family_id)

    def list_for_user(self, user_id: uuid.UUID) -> list[tuple[Family, FamilyMembership]]:
        stmt = (
            select(Family, FamilyMembership)
            .join(FamilyMembership, Family.id == FamilyMembership.family_id)
            .where(
                FamilyMembership.user_id == user_id,
                FamilyMembership.status == MembershipStatus.ACTIVE.value,
            )
            .order_by(Family.created_at.asc())
        )
        return list(self.db.execute(stmt).all())

    def get_membership(
        self, *, family_id: uuid.UUID, user_id: uuid.UUID
    ) -> FamilyMembership | None:
        stmt = select(FamilyMembership).where(
            FamilyMembership.family_id == family_id,
            FamilyMembership.user_id == user_id,
        )
        return self.db.scalar(stmt)

    def get_active_membership(
        self, *, family_id: uuid.UUID, user_id: uuid.UUID
    ) -> FamilyMembership | None:
        stmt = select(FamilyMembership).where(
            FamilyMembership.family_id == family_id,
            FamilyMembership.user_id == user_id,
            FamilyMembership.status == MembershipStatus.ACTIVE.value,
        )
        return self.db.scalar(stmt)

    def add_or_reactivate_membership(
        self, *, family_id: uuid.UUID, user_id: uuid.UUID, role: str
    ) -> FamilyMembership:
        existing = self.get_membership(family_id=family_id, user_id=user_id)
        if existing is not None:
            existing.role = role
            existing.status = MembershipStatus.ACTIVE.value
            existing.removed_at = None
            existing.joined_at = utc_now()
            self.db.add(existing)
            self.db.flush()
            return existing

        membership = FamilyMembership(
            family_id=family_id,
            user_id=user_id,
            role=role,
            status=MembershipStatus.ACTIVE.value,
        )
        self.db.add(membership)
        self.db.flush()
        return membership

    def list_active_members(self, family_id: uuid.UUID) -> list[tuple[FamilyMembership, User]]:
        stmt = (
            select(FamilyMembership, User)
            .join(User, FamilyMembership.user_id == User.id)
            .where(
                FamilyMembership.family_id == family_id,
                FamilyMembership.status == MembershipStatus.ACTIVE.value,
            )
            .order_by(FamilyMembership.joined_at.asc())
        )
        return list(self.db.execute(stmt).all())

    def count_active_admins(self, family_id: uuid.UUID) -> int:
        stmt = (
            select(func.count())
            .select_from(FamilyMembership)
            .where(
                FamilyMembership.family_id == family_id,
                FamilyMembership.status == MembershipStatus.ACTIVE.value,
                FamilyMembership.role == FamilyRole.ADMIN.value,
            )
        )
        return int(self.db.scalar(stmt) or 0)

    def update_member_role(
        self, membership: FamilyMembership, role: str
    ) -> FamilyMembership:
        membership.role = role
        self.db.add(membership)
        self.db.flush()
        return membership

    def mark_member_removed(self, membership: FamilyMembership) -> FamilyMembership:
        membership.status = MembershipStatus.REMOVED.value
        membership.removed_at = utc_now()
        self.db.add(membership)
        self.db.flush()
        return membership


class InvitationRepository:
    """Encapsulates SQL queries for family invitations."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create(
        self,
        *,
        family_id: uuid.UUID,
        invited_by_user_id: uuid.UUID,
        invitee_email: str,
        role: str,
        token_hash: str,
        expires_at: datetime,
    ) -> FamilyInvitation:
        invitation = FamilyInvitation(
            family_id=family_id,
            invited_by_user_id=invited_by_user_id,
            invitee_email=normalize_email(invitee_email),
            role=role,
            token_hash=token_hash,
            expires_at=expires_at,
        )
        self.db.add(invitation)
        self.db.flush()
        return invitation

    def get_by_token_hash(self, token_hash: str) -> FamilyInvitation | None:
        stmt = select(FamilyInvitation).where(FamilyInvitation.token_hash == token_hash)
        return self.db.scalar(stmt)

    def get_by_id_in_family(
        self, *, invitation_id: uuid.UUID, family_id: uuid.UUID
    ) -> FamilyInvitation | None:
        stmt = select(FamilyInvitation).where(
            FamilyInvitation.id == invitation_id,
            FamilyInvitation.family_id == family_id,
        )
        return self.db.scalar(stmt)

    def list_for_family(self, family_id: uuid.UUID) -> list[FamilyInvitation]:
        stmt = (
            select(FamilyInvitation)
            .where(FamilyInvitation.family_id == family_id)
            .order_by(FamilyInvitation.created_at.desc())
        )
        return list(self.db.scalars(stmt).all())

    def mark_accepted(self, invitation: FamilyInvitation) -> FamilyInvitation:
        invitation.accepted_at = utc_now()
        self.db.add(invitation)
        self.db.flush()
        return invitation

    def revoke(self, invitation: FamilyInvitation) -> FamilyInvitation:
        if invitation.revoked_at is None:
            invitation.revoked_at = utc_now()
            self.db.add(invitation)
            self.db.flush()
        return invitation
