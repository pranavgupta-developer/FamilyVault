"""Business logic for expiration reminder evaluation and notification management."""

import logging
import uuid
from datetime import UTC, datetime

from fastapi import status
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import AppError
from app.modules.documents.repository import DocumentRepository
from app.modules.notifications.email import EmailNotifier
from app.modules.notifications.models import Notification, NotificationType
from app.modules.notifications.repository import NotificationRepository
from app.modules.notifications.schemas import (
    ExpirationCheckResponse,
    NotificationListResponse,
    NotificationResponse,
)
from app.modules.users.models import User

logger = logging.getLogger(__name__)

# Reminder thresholds in days (expired, 7-day urgent, 30-day upcoming)
_REMINDER_WINDOWS = (0, 7, 30)


def _to_response(item: Notification) -> NotificationResponse:
    return NotificationResponse(
        id=item.id,
        family_id=item.family_id,
        document_id=item.document_id,
        notification_type=item.notification_type,
        reminder_window_days=item.reminder_window_days,
        title=item.title,
        message=item.message,
        is_read=item.is_read,
        emailed_at=item.emailed_at,
        created_at=item.created_at,
    )


class NotificationService:
    """Evaluates document expiration dates and manages user notifications."""

    def __init__(self, db: Session, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.docs = DocumentRepository(db)
        self.notifications = NotificationRepository(db)
        self.emailer = EmailNotifier(settings)

    def list_notifications(
        self, *, user: User, unread_only: bool = False
    ) -> NotificationListResponse:
        items = self.notifications.list_for_user(user.id, unread_only=unread_only)
        unread_count = self.notifications.count_unread(user.id)
        return NotificationListResponse(
            unread_count=unread_count,
            items=[_to_response(i) for i in items],
        )

    def mark_read(self, *, user: User, notification_id: uuid.UUID) -> NotificationResponse:
        item = self.notifications.get_by_id_for_user(
            notification_id=notification_id, user_id=user.id
        )
        if item is None:
            raise AppError(
                "Notification not found.",
                code="notification_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        self.notifications.mark_read(item)
        self.db.commit()
        self.db.refresh(item)
        return _to_response(item)

    def mark_all_read(self, *, user: User) -> int:
        updated = self.notifications.mark_all_read(user.id)
        self.db.commit()
        return updated

    def check_expirations_for_user(self, *, user: User) -> ExpirationCheckResponse:
        now = datetime.now(UTC)
        today = now.date()
        max_window = self.settings.expiration_reminder_days
        accessible = self.docs.list_accessible_for_user(user_id=user.id, now=now)

        created_items: list[Notification] = []
        for doc, _, _ in accessible:
            if doc.expiration_date is None:
                continue
            days_left = (doc.expiration_date - today).days
            if days_left > max_window:
                continue

            if days_left < 0:
                notif_type = NotificationType.DOCUMENT_EXPIRED.value
                window_days = 0
                title = f"Document expired: {doc.title}"
                message = (
                    f"Expired on {doc.expiration_date.isoformat()}. "
                    "Review renewal options inside FamilyVault."
                )
            else:
                matching_windows = [w for w in _REMINDER_WINDOWS if days_left <= w <= max_window]
                window_days = min(matching_windows) if matching_windows else max_window
                notif_type = NotificationType.EXPIRATION_UPCOMING.value
                title = f"Renewal reminder: {doc.title}"
                message = (
                    f"Expires in {days_left} day(s) on {doc.expiration_date.isoformat()}."
                )

            if self.notifications.exists(
                user_id=user.id,
                document_id=doc.id,
                notification_type=notif_type,
                reminder_window_days=window_days,
            ):
                continue

            created = self.notifications.create(
                user_id=user.id,
                family_id=doc.family_id,
                document_id=doc.id,
                notification_type=notif_type,
                reminder_window_days=window_days,
                title=title,
                message=message,
            )
            created_items.append(created)

        emailed_count = 0
        if created_items and self.emailer.send_expiration_digest(
            recipient_email=user.email,
            reminder_count=len(created_items),
        ):
            self.notifications.mark_emailed(created_items)
            emailed_count = len(created_items)

        self.db.commit()
        unread_count = self.notifications.count_unread(user.id)
        logger.info(
            "Expiration check completed",
            extra={
                "user_id": str(user.id),
                "generated_count": len(created_items),
                "emailed_count": emailed_count,
            },
        )
        return ExpirationCheckResponse(
            generated_count=len(created_items),
            emailed_count=emailed_count,
            smtp_enabled=self.settings.smtp_enabled,
            unread_count=unread_count,
        )
