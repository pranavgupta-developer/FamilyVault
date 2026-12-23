"""Authentication and session validation dependencies."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import AppError
from app.core.security import ensure_utc, hash_token
from app.db.session import get_db
from app.modules.auth.models import UserSession
from app.modules.auth.repository import SessionRepository
from app.modules.users.models import User
from app.modules.users.repository import UserRepository


@dataclass(frozen=True)
class AuthContext:
    """Authenticated user paired with their verified active session."""

    user: User
    session: UserSession


def get_auth_context(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthContext:
    """Authenticate requests from the HttpOnly session cookie."""
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise AppError(
            "Authentication required.",
            code="unauthenticated",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    sessions = SessionRepository(db)
    session = sessions.get_by_token_hash(hash_token(raw_token))
    now = datetime.now(UTC)

    if (
        session is None
        or session.revoked_at is not None
        or ensure_utc(session.expires_at) <= now
    ):
        raise AppError(
            "Session is invalid or expired.",
            code="invalid_session",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    user = UserRepository(db).get_by_id(session.user_id)
    if user is None or not user.is_active:
        raise AppError(
            "User account is inactive or unavailable.",
            code="account_unavailable",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    sessions.touch_session(session)
    db.commit()
    return AuthContext(user=user, session=session)


def get_current_user(auth: Annotated[AuthContext, Depends(get_auth_context)]) -> User:
    """Return the authenticated User from the verified session context."""
    return auth.user


AuthContextDep = Annotated[AuthContext, Depends(get_auth_context)]
CurrentUserDep = Annotated[User, Depends(get_current_user)]
