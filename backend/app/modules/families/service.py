"""Family workspace, invitation, and role management business logic."""

import logging
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import status
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import AppError
from app.core.security import (
    ensure_utc,
    generate_opaque_token,
    hash_token,
    normalize_email,
)
from app.modules.audit.repository import AuditRepository
from app.modules.families.dependencies import FamilyMembershipContext
from app.modules.families.models import FamilyInvitation, FamilyRole
from app.modules.families.repository import FamilyRepository, InvitationRepository
from app.modules.families.schemas import (
    FamilyMemberResponse,
    FamilyResponse,
    InvitationCreatedResponse,
    InvitationPreviewResponse,
    InvitationStatus,
    InvitationSummaryResponse,
)
from app.modules.users.models import User
from app.modules.users.repository import UserRepository

logger = logging.getLogger(__name__)


def _derive_invitation_status(invitation: FamilyInvitation, now: datetime) -> InvitationStatus:
    if invitation.revoked_at is not None:
        return "revoked"
    if invitation.accepted_at is not None:
        return "accepted"
    if ensure_utc(invitation.expires_at) <= now:
        return "expired"
    return "pending"


class FamilyService:
    """Service layer for family workspaces, members, roles, and invitations."""

    def __init__(self, db: Session, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.families = FamilyRepository(db)
        self.invitations = InvitationRepository(db)
        self.users = UserRepository(db)
        self.audit = AuditRepository(db)

    def create_family(self, *, user: User, name: str) -> FamilyResponse:
        family = self.families.create_family(name=name, created_by_user_id=user.id)
        membership = self.families.add_or_reactivate_membership(
            family_id=family.id,
            user_id=user.id,
            role=FamilyRole.ADMIN.value,
        )
        self.audit.record(
            user_id=user.id,
            family_id=family.id,
            action="family_created",
            resource_type="family",
            resource_id=str(family.id),
        )
        self.db.commit()
        self.db.refresh(family)

        logger.info(
            "Family workspace created",
            extra={"family_id": str(family.id), "user_id": str(user.id)},
        )
        return FamilyResponse(
            id=family.id,
            name=family.name,
            my_role=FamilyRole(membership.role),
            created_at=family.created_at,
        )

    def list_my_families(self, *, user: User) -> list[FamilyResponse]:
        rows = self.families.list_for_user(user.id)
        return [
            FamilyResponse(
                id=family.id,
                name=family.name,
                my_role=FamilyRole(membership.role),
                created_at=family.created_at,
            )
            for family, membership in rows
        ]

    def get_family(self, *, ctx: FamilyMembershipContext) -> FamilyResponse:
        return FamilyResponse(
            id=ctx.family.id,
            name=ctx.family.name,
            my_role=FamilyRole(ctx.membership.role),
            created_at=ctx.family.created_at,
        )

    def list_members(self, *, ctx: FamilyMembershipContext) -> list[FamilyMemberResponse]:
        rows = self.families.list_active_members(ctx.family.id)
        return [
            FamilyMemberResponse(
                user_id=member_user.id,
                email=member_user.email,
                full_name=member_user.full_name,
                role=FamilyRole(membership.role),
                joined_at=membership.joined_at,
            )
            for membership, member_user in rows
        ]

    def create_invitation(
        self,
        *,
        ctx: FamilyMembershipContext,
        invitee_email: str,
        role: FamilyRole,
    ) -> InvitationCreatedResponse:
        normalized_email = normalize_email(invitee_email)
        existing_user = self.users.get_by_email(normalized_email)
        if existing_user is not None:
            active_membership = self.families.get_active_membership(
                family_id=ctx.family.id,
                user_id=existing_user.id,
            )
            if active_membership is not None:
                raise AppError(
                    "This user is already an active member of the family.",
                    code="already_family_member",
                    status_code=status.HTTP_409_CONFLICT,
                )

        raw_token = generate_opaque_token()
        expires_at = datetime.now(UTC) + timedelta(hours=self.settings.invitation_ttl_hours)
        invitation = self.invitations.create(
            family_id=ctx.family.id,
            invited_by_user_id=ctx.user.id,
            invitee_email=normalized_email,
            role=role.value,
            token_hash=hash_token(raw_token),
            expires_at=expires_at,
        )
        self.db.commit()
        self.db.refresh(invitation)

        logger.info(
            "Family invitation created",
            extra={
                "family_id": str(ctx.family.id),
                "invitation_id": str(invitation.id),
                "role": role.value,
            },
        )
        return InvitationCreatedResponse(
            id=invitation.id,
            family_id=invitation.family_id,
            invitee_email=invitation.invitee_email,
            role=FamilyRole(invitation.role),
            status="pending",
            expires_at=invitation.expires_at,
            created_at=invitation.created_at,
            invite_token=raw_token,
        )

    def list_invitations(
        self, *, ctx: FamilyMembershipContext
    ) -> list[InvitationSummaryResponse]:
        now = datetime.now(UTC)
        invitations = self.invitations.list_for_family(ctx.family.id)
        return [
            InvitationSummaryResponse(
                id=inv.id,
                family_id=inv.family_id,
                invitee_email=inv.invitee_email,
                role=FamilyRole(inv.role),
                status=_derive_invitation_status(inv, now),
                expires_at=inv.expires_at,
                created_at=inv.created_at,
            )
            for inv in invitations
        ]

    def revoke_invitation(
        self, *, ctx: FamilyMembershipContext, invitation_id: uuid.UUID
    ) -> None:
        invitation = self.invitations.get_by_id_in_family(
            invitation_id=invitation_id,
            family_id=ctx.family.id,
        )
        if invitation is None:
            raise AppError(
                "Invitation not found.",
                code="invitation_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        if invitation.accepted_at is not None:
            raise AppError(
                "Cannot revoke an invitation that has already been accepted.",
                code="invitation_already_accepted",
                status_code=status.HTTP_409_CONFLICT,
            )
        self.invitations.revoke(invitation)
        self.db.commit()
        logger.info(
            "Family invitation revoked",
            extra={"family_id": str(ctx.family.id), "invitation_id": str(invitation.id)},
        )

    def preview_invitation(self, *, token: str) -> InvitationPreviewResponse:
        invitation = self.invitations.get_by_token_hash(hash_token(token))
        if invitation is None:
            raise AppError(
                "Invitation not found.",
                code="invitation_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        family = self.families.get_by_id(invitation.family_id)
        if family is None:
            raise AppError(
                "Family workspace not found.",
                code="family_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        return InvitationPreviewResponse(
            family_id=family.id,
            family_name=family.name,
            invitee_email=invitation.invitee_email,
            role=FamilyRole(invitation.role),
            status=_derive_invitation_status(invitation, datetime.now(UTC)),
            expires_at=invitation.expires_at,
        )

    def accept_invitation(self, *, user: User, token: str) -> FamilyResponse:
        now = datetime.now(UTC)
        invitation = self.invitations.get_by_token_hash(hash_token(token))
        if (
            invitation is None
            or invitation.revoked_at is not None
            or invitation.accepted_at is not None
            or ensure_utc(invitation.expires_at) <= now
        ):
            raise AppError(
                "Invitation token is invalid or has expired.",
                code="invalid_invitation",
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        if normalize_email(user.email) != invitation.invitee_email:
            raise AppError(
                "This invitation was issued for a different email address.",
                code="invitation_email_mismatch",
                status_code=status.HTTP_403_FORBIDDEN,
            )

        family = self.families.get_by_id(invitation.family_id)
        if family is None:
            raise AppError(
                "Family workspace not found.",
                code="family_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        membership = self.families.add_or_reactivate_membership(
            family_id=family.id,
            user_id=user.id,
            role=invitation.role,
        )
        self.invitations.mark_accepted(invitation)
        self.db.commit()

        logger.info(
            "Family invitation accepted",
            extra={"family_id": str(family.id), "user_id": str(user.id)},
        )
        return FamilyResponse(
            id=family.id,
            name=family.name,
            my_role=FamilyRole(membership.role),
            created_at=family.created_at,
        )

    def update_member_role(
        self,
        *,
        ctx: FamilyMembershipContext,
        target_user_id: uuid.UUID,
        new_role: FamilyRole,
    ) -> FamilyMemberResponse:
        membership = self.families.get_active_membership(
            family_id=ctx.family.id,
            user_id=target_user_id,
        )
        if membership is None:
            raise AppError(
                "Family member not found.",
                code="member_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        if (
            membership.role == FamilyRole.ADMIN.value
            and new_role != FamilyRole.ADMIN
            and self.families.count_active_admins(ctx.family.id) <= 1
        ):
            raise AppError(
                "Cannot demote the last active family administrator.",
                code="last_admin_required",
                status_code=status.HTTP_409_CONFLICT,
            )

        updated = self.families.update_member_role(membership, new_role.value)
        target_user = self.users.get_by_id(target_user_id)
        self.audit.record(
            user_id=ctx.user.id,
            family_id=ctx.family.id,
            action="member_role_updated",
            resource_type="membership",
            resource_id=str(target_user_id),
            details={"new_role": new_role.value},
        )
        self.db.commit()

        if target_user is None:
            raise AppError("User not found.", code="user_not_found", status_code=404)

        logger.info(
            "Family member role updated",
            extra={
                "family_id": str(ctx.family.id),
                "target_user_id": str(target_user_id),
                "new_role": new_role.value,
            },
        )
        return FamilyMemberResponse(
            user_id=target_user.id,
            email=target_user.email,
            full_name=target_user.full_name,
            role=FamilyRole(updated.role),
            joined_at=updated.joined_at,
        )

    def remove_member(
        self, *, ctx: FamilyMembershipContext, target_user_id: uuid.UUID
    ) -> None:
        membership = self.families.get_active_membership(
            family_id=ctx.family.id,
            user_id=target_user_id,
        )
        if membership is None:
            raise AppError(
                "Family member not found.",
                code="member_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        if (
            membership.role == FamilyRole.ADMIN.value
            and self.families.count_active_admins(ctx.family.id) <= 1
        ):
            raise AppError(
                "Cannot remove the last active family administrator.",
                code="last_admin_required",
                status_code=status.HTTP_409_CONFLICT,
            )

        self.families.mark_member_removed(membership)
        self.audit.record(
            user_id=ctx.user.id,
            family_id=ctx.family.id,
            action="member_removed",
            resource_type="membership",
            resource_id=str(target_user_id),
        )
        self.db.commit()
        logger.info(
            "Family member removed",
            extra={
                "family_id": str(ctx.family.id),
                "target_user_id": str(target_user_id),
            },
        )
