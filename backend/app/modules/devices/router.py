"""API routes for device registration and revocation."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.modules.auth.dependencies import CurrentUserDep
from app.modules.devices.schemas import DeviceRegisterRequest, DeviceResponse
from app.modules.devices.service import DeviceService

router = APIRouter(prefix="/api/v1/devices", tags=["devices"])

DbSessionDep = Annotated[Session, Depends(get_db)]


@router.post("", response_model=DeviceResponse, status_code=status.HTTP_201_CREATED)
def register_device(
    payload: DeviceRegisterRequest,
    current_user: CurrentUserDep,
    db: DbSessionDep,
) -> DeviceResponse:
    """Register a device public key for the authenticated user."""
    return DeviceService(db).register_device(user=current_user, payload=payload)


@router.get("", response_model=list[DeviceResponse])
def list_devices(
    current_user: CurrentUserDep,
    db: DbSessionDep,
) -> list[DeviceResponse]:
    """List registered devices belonging to the current user."""
    return DeviceService(db).list_devices(user=current_user)


@router.post("/{device_id}/revoke", response_model=DeviceResponse)
def revoke_device(
    device_id: uuid.UUID,
    current_user: CurrentUserDep,
    db: DbSessionDep,
) -> DeviceResponse:
    """Revoke one of the current user's registered devices."""
    return DeviceService(db).revoke_device(user=current_user, device_id=device_id)
