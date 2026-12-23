"""Pydantic schemas for expiration notifications and reminder checks."""

import uuid
from datetime import datetime

from pydantic import BaseModel


class NotificationResponse(BaseModel):
    """Notification item shown inside the authenticated dashboard."""

    id: uuid.UUID
    family_id: uuid.UUID
    document_id: uuid.UUID
    notification_type: str
    reminder_window_days: int
    title: str
    message: str
    is_read: bool
    emailed_at: datetime | None
    created_at: datetime


class NotificationListResponse(BaseModel):
    """Notifications paired with total unread count."""

    unread_count: int
    items: list[NotificationResponse]


class ExpirationCheckResponse(BaseModel):
    """Result summary after evaluating upcoming document expirations."""

    generated_count: int
    emailed_count: int
    smtp_enabled: bool
    unread_count: int
