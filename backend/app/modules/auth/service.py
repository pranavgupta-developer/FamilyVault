"""Authentication and session management business logic."""

import logging
import uuid
from datetime import UTC, datetime, timedelta

import pyotp
from fastapi import status
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import AppError
from app.core.security import (
    decrypt_server_secret,
    encrypt_server_secret,
    ensure_utc,
    generate_opaque_token,
    hash_password,
    hash_token,
    needs_rehash,
    normalize_email,
    verify_dummy_password,
    verify_password,
)
from app.modules.audit.repository import AuditRepository
from app.modules.auth.models import UserSession
from app.modules.auth.repository import SessionRepository
from app.modules.auth.schemas import (
    AuthResponse,
    LoginMfaRequiredResponse,
    MfaSetupResponse,
    MfaStatusResponse,
    SessionInfoResponse,
)
from app.modules.families.repository import FamilyRepository, InvitationRepository
from app.modules.users.models import User
from app.modules.users.repository import UserRepository

logger = logging.getLogger(__name__)


class AuthService:
    """Handles account registration, login, and session lifecycle."""

    def __init__(self, db: Session, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.users = UserRepository(db)
        self.sessions = SessionRepository(db)
        self.families = FamilyRepository(db)
        self.invitations = InvitationRepository(db)
        self.audit = AuditRepository(db)

    def _issue_session(
        self,
        *,
        user: User,
        user_agent: str | None,
        ip_address: str | None,
    ) -> tuple[UserSession, str]:
        raw_token = generate_opaque_token()
        expires_at = datetime.now(UTC) + timedelta(hours=self.settings.session_ttl_hours)
        session = self.sessions.create_session(
            user_id=user.id,
            token_hash=hash_token(raw_token),
            expires_at=expires_at,
            user_agent=user_agent,
            ip_address=ip_address,
        )
        return session, raw_token

    def register_user(
        self,
        *,
        email: str,
        full_name: str,
        password: str,
        user_agent: str | None,
        ip_address: str | None,
    ) -> tuple[AuthResponse, str]:
        if not self.settings.allow_self_registration and self.users.count_users() > 0:
            raise AppError(
                "Self-registration is disabled. Use a family invitation link to register.",
                code="self_registration_disabled",
                status_code=status.HTTP_403_FORBIDDEN,
            )

        normalized_email = normalize_email(email)
        if self.users.get_by_email(normalized_email) is not None:
            raise AppError(
                "An account with this email already exists.",
                code="email_already_registered",
                status_code=status.HTTP_409_CONFLICT,
            )

        user = self.users.create(
            email=normalized_email,
            full_name=full_name,
            password_hash=hash_password(password),
        )
        session, raw_token = self._issue_session(
            user=user, user_agent=user_agent, ip_address=ip_address
        )
        self.db.commit()
        self.db.refresh(user)
        self.db.refresh(session)

        logger.info("User account registered", extra={"user_id": str(user.id)})
        return (
            AuthResponse(
                user_id=user.id,
                email=user.email,
                full_name=user.full_name,
                session_id=session.id,
                expires_at=session.expires_at,
            ),
            raw_token,
        )

    def register_via_invitation(
        self,
        *,
        token: str,
        full_name: str,
        password: str,
        user_agent: str | None,
        ip_address: str | None,
    ) -> tuple[AuthResponse, str]:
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

        if self.users.get_by_email(invitation.invitee_email) is not None:
            raise AppError(
                "An account with this email already exists. "
                "Please log in to accept the invitation.",
                code="email_already_registered",
                status_code=status.HTTP_409_CONFLICT,
            )

        user = self.users.create(
            email=invitation.invitee_email,
            full_name=full_name,
            password_hash=hash_password(password),
        )
        self.invitations.mark_accepted(invitation)
        self.families.add_or_reactivate_membership(
            family_id=invitation.family_id,
            user_id=user.id,
            role=invitation.role,
        )
        session, raw_token = self._issue_session(
            user=user, user_agent=user_agent, ip_address=ip_address
        )
        self.db.commit()
        self.db.refresh(user)
        self.db.refresh(session)

        logger.info(
            "User registered via family invitation",
            extra={"user_id": str(user.id), "family_id": str(invitation.family_id)},
        )
        return (
            AuthResponse(
                user_id=user.id,
                email=user.email,
                full_name=user.full_name,
                session_id=session.id,
                expires_at=session.expires_at,
                joined_family_id=invitation.family_id,
            ),
            raw_token,
        )

    def login(
        self,
        *,
        email: str,
        password: str,
        user_agent: str | None,
        ip_address: str | None,
    ) -> tuple[AuthResponse | LoginMfaRequiredResponse, str | None]:
        user = self.users.get_by_email(email)
        if user is None:
            verify_dummy_password(password)
            self.audit.record(
                action="login_failed",
                resource_type="session",
                outcome="failure",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "invalid_credentials"},
            )
            self.db.commit()
            raise AppError(
                "Invalid email or password.",
                code="invalid_credentials",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        if not verify_password(password, user.password_hash):
            logger.warning("Failed login attempt", extra={"user_id": str(user.id)})
            self.audit.record(
                user_id=user.id,
                action="login_failed",
                resource_type="session",
                outcome="failure",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "invalid_credentials"},
            )
            self.db.commit()
            raise AppError(
                "Invalid email or password.",
                code="invalid_credentials",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        if not user.is_active:
            raise AppError(
                "This user account is disabled.",
                code="account_disabled",
                status_code=status.HTTP_403_FORBIDDEN,
            )

        if needs_rehash(user.password_hash):
            user.password_hash = hash_password(password)
            self.db.add(user)

        if user.mfa_enabled:
            challenge_token = generate_opaque_token()
            challenge_expires = datetime.now(UTC) + timedelta(
                minutes=self.settings.mfa_challenge_ttl_minutes
            )
            self.sessions.create_mfa_challenge(
                user_id=user.id,
                token_hash=hash_token(challenge_token),
                expires_at=challenge_expires,
            )
            self.audit.record(
                user_id=user.id,
                action="login_mfa_challenge",
                resource_type="session",
                outcome="success",
                ip_address=ip_address,
                user_agent=user_agent,
            )
            self.db.commit()
            return (
                LoginMfaRequiredResponse(
                    mfa_challenge_token=challenge_token,
                    expires_at=challenge_expires,
                ),
                None,
            )

        session, raw_token = self._issue_session(
            user=user, user_agent=user_agent, ip_address=ip_address
        )
        self.audit.record(
            user_id=user.id,
            action="login_success",
            resource_type="session",
            resource_id=str(session.id),
            ip_address=ip_address,
            user_agent=user_agent,
        )
        self.db.commit()
        self.db.refresh(session)

        logger.info(
            "User logged in",
            extra={"user_id": str(user.id), "session_id": str(session.id)},
        )
        return (
            AuthResponse(
                user_id=user.id,
                email=user.email,
                full_name=user.full_name,
                session_id=session.id,
                expires_at=session.expires_at,
            ),
            raw_token,
        )

    def complete_mfa_login(
        self,
        *,
        mfa_challenge_token: str,
        code: str,
        user_agent: str | None,
        ip_address: str | None,
    ) -> tuple[AuthResponse, str]:
        now = datetime.now(UTC)
        challenge = self.sessions.get_mfa_challenge_by_hash(hash_token(mfa_challenge_token))
        if (
            challenge is None
            or challenge.consumed_at is not None
            or ensure_utc(challenge.expires_at) <= now
        ):
            raise AppError(
                "MFA challenge is invalid or expired.",
                code="invalid_mfa_challenge",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        user = self.users.get_by_id(challenge.user_id)
        if (
            user is None
            or not user.is_active
            or not user.mfa_enabled
            or not user.mfa_secret_encrypted
        ):
            raise AppError(
                "MFA is not configured for this account.",
                code="mfa_not_configured",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        secret = decrypt_server_secret(user.mfa_secret_encrypted, self.settings.server_secret_key)
        if secret is None or not pyotp.TOTP(secret).verify(code, valid_window=1):
            self.audit.record(
                user_id=user.id,
                action="login_mfa_failed",
                resource_type="session",
                outcome="failure",
                ip_address=ip_address,
                user_agent=user_agent,
            )
            self.db.commit()
            raise AppError(
                "Invalid authenticator verification code.",
                code="invalid_mfa_code",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        self.sessions.consume_mfa_challenge(challenge)
        session, raw_token = self._issue_session(
            user=user, user_agent=user_agent, ip_address=ip_address
        )
        self.audit.record(
            user_id=user.id,
            action="login_mfa_success",
            resource_type="session",
            resource_id=str(session.id),
            ip_address=ip_address,
            user_agent=user_agent,
        )
        self.db.commit()
        self.db.refresh(session)

        return (
            AuthResponse(
                user_id=user.id,
                email=user.email,
                full_name=user.full_name,
                session_id=session.id,
                expires_at=session.expires_at,
            ),
            raw_token,
        )

    def setup_mfa(self, *, user: User) -> MfaSetupResponse:
        if user.mfa_enabled:
            raise AppError(
                "MFA is already enabled on this account.",
                code="mfa_already_enabled",
                status_code=status.HTTP_409_CONFLICT,
            )
        secret = pyotp.random_base32()
        user.mfa_secret_encrypted = encrypt_server_secret(secret, self.settings.server_secret_key)
        self.db.add(user)
        self.db.commit()
        uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="FamilyVault")
        return MfaSetupResponse(secret=secret, otpauth_uri=uri)

    def verify_mfa_setup(self, *, user: User, code: str) -> MfaStatusResponse:
        if not user.mfa_secret_encrypted:
            raise AppError(
                "Start MFA setup before verifying a code.",
                code="mfa_setup_required",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        secret = decrypt_server_secret(user.mfa_secret_encrypted, self.settings.server_secret_key)
        if secret is None or not pyotp.TOTP(secret).verify(code, valid_window=1):
            raise AppError(
                "Invalid authenticator verification code.",
                code="invalid_mfa_code",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        user.mfa_enabled = True
        self.db.add(user)
        self.audit.record(
            user_id=user.id,
            action="mfa_enabled",
            resource_type="user",
            resource_id=str(user.id),
        )
        self.db.commit()
        return MfaStatusResponse(mfa_enabled=True)

    def disable_mfa(self, *, user: User, password: str, code: str) -> MfaStatusResponse:
        if not user.mfa_enabled or not user.mfa_secret_encrypted:
            raise AppError(
                "MFA is not currently enabled.",
                code="mfa_not_enabled",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        if not verify_password(password, user.password_hash):
            raise AppError(
                "Incorrect account password.",
                code="invalid_credentials",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        secret = decrypt_server_secret(user.mfa_secret_encrypted, self.settings.server_secret_key)
        if secret is None or not pyotp.TOTP(secret).verify(code, valid_window=1):
            raise AppError(
                "Invalid authenticator verification code.",
                code="invalid_mfa_code",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        user.mfa_enabled = False
        user.mfa_secret_encrypted = None
        self.db.add(user)
        self.audit.record(
            user_id=user.id,
            action="mfa_disabled",
            resource_type="user",
            resource_id=str(user.id),
        )
        self.db.commit()
        return MfaStatusResponse(mfa_enabled=False)

    def revoke_other_sessions(self, *, user: User, current_session: UserSession) -> int:
        count = self.sessions.revoke_other_sessions(
            user_id=user.id, keep_session_id=current_session.id
        )
        self.audit.record(
            user_id=user.id,
            action="sessions_revoked_all_others",
            resource_type="session",
            details={"revoked_count": count},
        )
        self.db.commit()
        return count

    def logout(self, session: UserSession) -> None:
        self.sessions.revoke_session(session)
        self.db.commit()
        logger.info(
            "User session revoked on logout",
            extra={"user_id": str(session.user_id), "session_id": str(session.id)},
        )

    def list_active_sessions(
        self, *, user: User, current_session: UserSession
    ) -> list[SessionInfoResponse]:
        sessions = self.sessions.list_active_for_user(user.id, now=datetime.now(UTC))
        return [
            SessionInfoResponse(
                id=s.id,
                user_agent=s.user_agent,
                ip_address=s.ip_address,
                created_at=s.created_at,
                last_seen_at=s.last_seen_at,
                expires_at=s.expires_at,
                is_current=(s.id == current_session.id),
            )
            for s in sessions
        ]

    def revoke_session_by_id(self, *, user: User, session_id: uuid.UUID) -> None:
        session = self.sessions.get_by_id_for_user(session_id=session_id, user_id=user.id)
        if session is None:
            raise AppError(
                "Session not found.",
                code="session_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        self.sessions.revoke_session(session)
        self.db.commit()
        logger.info(
            "User session revoked",
            extra={"user_id": str(user.id), "session_id": str(session.id)},
        )
