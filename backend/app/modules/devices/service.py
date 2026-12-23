"""Business logic for trusted device registration and revocation."""

import hashlib
import logging
import uuid

from fastapi import status
from sqlalchemy.orm import Session

from app.core.exceptions import AppError
from app.modules.audit.repository import AuditRepository
from app.modules.devices.models import DeviceStatus, UserDevice
from app.modules.devices.repository import DeviceRepository
from app.modules.devices.schemas import DeviceRegisterRequest, DeviceResponse
from app.modules.users.models import User

logger = logging.getLogger(__name__)


def _to_device_response(device: UserDevice) -> DeviceResponse:
    return DeviceResponse(
        id=device.id,
        device_name=device.device_name,
        algorithm=device.algorithm,
        fingerprint_sha256=device.fingerprint_sha256,
        status=device.status,
        created_at=device.created_at,
        last_seen_at=device.last_seen_at,
        revoked_at=device.revoked_at,
    )


class DeviceService:
    """Manages per-user device registrations and revocations."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.devices = DeviceRepository(db)
        self.audit = AuditRepository(db)

    def register_device(
        self, *, user: User, payload: DeviceRegisterRequest
    ) -> DeviceResponse:
        fingerprint = hashlib.sha256(
            payload.device_public_key_spki_b64.encode("utf-8")
        ).hexdigest()
        device = self.devices.create(
            user_id=user.id,
            device_name=payload.device_name,
            algorithm=payload.algorithm,
            device_public_key_spki=payload.device_public_key_spki_b64,
            fingerprint_sha256=fingerprint,
        )
        self.audit.record(
            user_id=user.id,
            action="device_registered",
            resource_type="device",
            resource_id=str(device.id),
            details={"fingerprint_prefix": fingerprint[:12]},
        )
        self.db.commit()
        self.db.refresh(device)
        logger.info(
            "Device registered",
            extra={"user_id": str(user.id), "device_id": str(device.id)},
        )
        return _to_device_response(device)

    def list_devices(self, *, user: User) -> list[DeviceResponse]:
        return [_to_device_response(d) for d in self.devices.list_for_user(user.id)]

    def revoke_device(self, *, user: User, device_id: uuid.UUID) -> DeviceResponse:
        device = self.devices.get_by_id_for_user(device_id=device_id, user_id=user.id)
        if device is None:
            raise AppError(
                "Device not found.",
                code="device_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        if device.status == DeviceStatus.REVOKED.value:
            raise AppError(
                "Device is already revoked.",
                code="device_already_revoked",
                status_code=status.HTTP_409_CONFLICT,
            )

        revoked = self.devices.revoke(device)
        self.audit.record(
            user_id=user.id,
            action="device_revoked",
            resource_type="device",
            resource_id=str(device.id),
        )
        self.db.commit()
        self.db.refresh(revoked)
        logger.info(
            "Device revoked",
            extra={"user_id": str(user.id), "device_id": str(device.id)},
        )
        return _to_device_response(revoked)
