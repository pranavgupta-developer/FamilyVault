"""Pydantic schemas for device registration and revocation."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class DeviceRegisterRequest(BaseModel):
    """Register a browser/device public key."""

    device_name: str = Field(min_length=2, max_length=120)
    algorithm: Literal["ECDSA-P256"] = "ECDSA-P256"
    device_public_key_spki_b64: str = Field(min_length=32, max_length=2048)


class DeviceResponse(BaseModel):
    """Registered device metadata."""

    id: uuid.UUID
    device_name: str
    algorithm: str
    fingerprint_sha256: str
    status: str
    created_at: datetime
    last_seen_at: datetime
    revoked_at: datetime | None
