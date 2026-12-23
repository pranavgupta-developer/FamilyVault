"""User database repository."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import normalize_email
from app.modules.users.models import User


class UserRepository:
    """Encapsulates all SQL queries for User records."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_id(self, user_id: uuid.UUID) -> User | None:
        return self.db.get(User, user_id)

    def get_by_email(self, email: str) -> User | None:
        normalized = normalize_email(email)
        stmt = select(User).where(User.email == normalized)
        return self.db.scalar(stmt)

    def count_users(self) -> int:
        stmt = select(func.count()).select_from(User)
        return int(self.db.scalar(stmt) or 0)

    def create(self, *, email: str, full_name: str, password_hash: str) -> User:
        user = User(
            email=normalize_email(email),
            full_name=full_name.strip(),
            password_hash=password_hash,
        )
        self.db.add(user)
        self.db.flush()
        return user

    def update_full_name(self, user: User, full_name: str) -> User:
        user.full_name = full_name.strip()
        self.db.add(user)
        self.db.flush()
        return user
