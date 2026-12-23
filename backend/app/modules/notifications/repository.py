"""Repository for Notification records."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.modules.notifications.models import Notification
from app.modules.users.models import utc_now


class NotificationRepository:
    """Encapsulates SQL queries for user expiration notifications."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def exists(
        self,
        *,
        user_id: uuid.UUID,
        document_id: uuid.UUID,
        notification_type: str,
        reminder_window_days: int,
    ) -> bool:
        stmt = (
            select(func.count())
            .select_from(Notification)
            .where(
                Notification.user_id == user_id,
                Notification.document_id == document_id,
                Notification.notification_type == notification_type,
                Notification.reminder_window_days == reminder_window_days,
            )
        )
        return int(self.db.scalar(stmt) or 0) > 0

    def create(
        self,
        *,
        user_id: uuid.UUID,
        family_id: uuid.UUID,
        document_id: uuid.UUID,
        notification_type: str,
        reminder_window_days: int,
        title: str,
        message: str,
    ) -> Notification:
        item = Notification(
            user_id=user_id,
            family_id=family_id,
            document_id=document_id,
            notification_type=notification_type,
            reminder_window_days=reminder_window_days,
            title=title,
            message=message,
        )
        self.db.add(item)
        self.db.flush()
        return item

    def list_for_user(
        self, user_id: uuid.UUID, *, unread_only: bool = False
    ) -> list[Notification]:
        stmt = select(Notification).where(Notification.user_id == user_id)
        if unread_only:
            stmt = stmt.where(Notification.is_read.is_(False))
        stmt = stmt.order_by(Notification.created_at.desc())
        return list(self.db.scalars(stmt).all())

    def count_unread(self, user_id: uuid.UUID) -> int:
        stmt = (
            select(func.count())
            .select_from(Notification)
            .where(Notification.user_id == user_id, Notification.is_read.is_(False))
        )
        return int(self.db.scalar(stmt) or 0)

    def get_by_id_for_user(
        self, *, notification_id: uuid.UUID, user_id: uuid.UUID
    ) -> Notification | None:
        stmt = select(Notification).where(
            Notification.id == notification_id,
            Notification.user_id == user_id,
        )
        return self.db.scalar(stmt)

    def mark_read(self, notification: Notification) -> Notification:
        notification.is_read = True
        self.db.add(notification)
        self.db.flush()
        return notification

    def mark_all_read(self, user_id: uuid.UUID) -> int:
        stmt = select(Notification).where(
            Notification.user_id == user_id,
            Notification.is_read.is_(False),
        )
        updated = 0
        for item in self.db.scalars(stmt).all():
            item.is_read = True
            self.db.add(item)
            updated += 1
        self.db.flush()
        return updated

    def mark_emailed(self, notifications: list[Notification]) -> None:
        now = utc_now()
        for item in notifications:
            item.emailed_at = now
            self.db.add(item)
        self.db.flush()
