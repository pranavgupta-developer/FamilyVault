"""Session database repository."""

import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.auth.models import MfaChallenge, UserSession
from app.modules.users.models import utc_now


class SessionRepository:
    """Encapsulates SQL queries for user session records."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create_session(
        self,
        *,
        user_id: uuid.UUID,
        token_hash: str,
        expires_at: datetime,
        user_agent: str | None,
        ip_address: str | None,
    ) -> UserSession:
        session = UserSession(
            user_id=user_id,
            token_hash=token_hash,
            expires_at=expires_at,
            user_agent=user_agent[:512] if user_agent else None,
            ip_address=ip_address[:64] if ip_address else None,
        )
        self.db.add(session)
        self.db.flush()
        return session

    def get_by_token_hash(self, token_hash: str) -> UserSession | None:
        stmt = select(UserSession).where(UserSession.token_hash == token_hash)
        return self.db.scalar(stmt)

    def get_by_id_for_user(
        self, *, session_id: uuid.UUID, user_id: uuid.UUID
    ) -> UserSession | None:
        stmt = select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
        )
        return self.db.scalar(stmt)

    def list_active_for_user(self, user_id: uuid.UUID, *, now: datetime) -> list[UserSession]:
        stmt = (
            select(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
            )
            .order_by(UserSession.created_at.desc())
        )
        return list(self.db.scalars(stmt).all())

    def touch_session(self, session: UserSession) -> None:
        session.last_seen_at = utc_now()
        self.db.add(session)

    def revoke_session(self, session: UserSession) -> UserSession:
        if session.revoked_at is None:
            session.revoked_at = utc_now()
            self.db.add(session)
            self.db.flush()
        return session

    def revoke_other_sessions(self, *, user_id: uuid.UUID, keep_session_id: uuid.UUID) -> int:
        stmt = select(UserSession).where(
            UserSession.user_id == user_id,
            UserSession.id != keep_session_id,
            UserSession.revoked_at.is_(None),
        )
        revoked = 0
        now = utc_now()
        for s in self.db.scalars(stmt).all():
            s.revoked_at = now
            self.db.add(s)
            revoked += 1
        self.db.flush()
        return revoked

    def create_mfa_challenge(
        self, *, user_id: uuid.UUID, token_hash: str, expires_at: datetime
    ) -> MfaChallenge:
        challenge = MfaChallenge(
            user_id=user_id,
            token_hash=token_hash,
            expires_at=expires_at,
        )
        self.db.add(challenge)
        self.db.flush()
        return challenge

    def get_mfa_challenge_by_hash(self, token_hash: str) -> MfaChallenge | None:
        stmt = select(MfaChallenge).where(MfaChallenge.token_hash == token_hash)
        return self.db.scalar(stmt)

    def consume_mfa_challenge(self, challenge: MfaChallenge) -> MfaChallenge:
        challenge.consumed_at = utc_now()
        self.db.add(challenge)
        self.db.flush()
        return challenge
