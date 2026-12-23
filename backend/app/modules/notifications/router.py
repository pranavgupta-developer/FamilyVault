"""API routes for expiration notifications and renewal reminders."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.modules.auth.dependencies import CurrentUserDep
from app.modules.notifications.schemas import (
    ExpirationCheckResponse,
    NotificationListResponse,
    NotificationResponse,
)
from app.modules.notifications.service import NotificationService

router = APIRouter(prefix="/api/v1/notifications", tags=["notifications"])

DbSessionDep = Annotated[Session, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings)]


@router.get("", response_model=NotificationListResponse)
def list_notifications(
    current_user: CurrentUserDep,
    db: DbSessionDep,
    settings: SettingsDep,
    unread_only: bool = False,
) -> NotificationListResponse:
    """List expiration notifications for the authenticated user."""
    return NotificationService(db, settings).list_notifications(
        user=current_user, unread_only=unread_only
    )


@router.post("/check-expirations", response_model=ExpirationCheckResponse)
def check_expirations(
    current_user: CurrentUserDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> ExpirationCheckResponse:
    """Evaluate accessible document expiration dates and generate due reminders."""
    return NotificationService(db, settings).check_expirations_for_user(user=current_user)


@router.patch("/{notification_id}/read", response_model=NotificationResponse)
def mark_notification_read(
    notification_id: uuid.UUID,
    current_user: CurrentUserDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> NotificationResponse:
    """Mark one notification as read."""
    return NotificationService(db, settings).mark_read(
        user=current_user, notification_id=notification_id
    )


@router.post("/mark-all-read")
def mark_all_notifications_read(
    current_user: CurrentUserDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> dict[str, int]:
    """Mark all notifications for the current user as read."""
    updated = NotificationService(db, settings).mark_all_read(user=current_user)
    return {"marked_read": updated}
