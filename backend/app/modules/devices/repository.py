"""Repository for UserDevice queries."""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.devices.models import DeviceStatus, UserDevice
from app.modules.users.models import utc_now


class DeviceRepository:
    """Encapsulates SQL queries for registered user devices."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create(
        self,
        *,
        user_id: uuid.UUID,
        device_name: str,
        algorithm: str,
        device_public_key_spki: str,
        fingerprint_sha256: str,
    ) -> UserDevice:
        device = UserDevice(
            user_id=user_id,
            device_name=device_name.strip(),
            algorithm=algorithm,
            device_public_key_spki=device_public_key_spki,
            fingerprint_sha256=fingerprint_sha256,
            status=DeviceStatus.ACTIVE.value,
        )
        self.db.add(device)
        self.db.flush()
        return device

    def list_for_user(self, user_id: uuid.UUID) -> list[UserDevice]:
        stmt = (
            select(UserDevice)
            .where(UserDevice.user_id == user_id)
            .order_by(UserDevice.created_at.desc())
        )
        return list(self.db.scalars(stmt).all())

    def get_by_id_for_user(
        self, *, device_id: uuid.UUID, user_id: uuid.UUID
    ) -> UserDevice | None:
        stmt = select(UserDevice).where(
            UserDevice.id == device_id,
            UserDevice.user_id == user_id,
        )
        return self.db.scalar(stmt)

    def revoke(self, device: UserDevice) -> UserDevice:
        device.status = DeviceStatus.REVOKED.value
        device.revoked_at = utc_now()
        self.db.add(device)
        self.db.flush()
        return device
