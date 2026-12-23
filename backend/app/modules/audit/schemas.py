"""Pydantic schemas for security audit logs."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AuditLogResponse(BaseModel):
    """Non-sensitive security event entry."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID | None
    family_id: uuid.UUID | None
    action: str
    resource_type: str
    resource_id: str | None
    outcome: str
    ip_address: str | None
    details: dict
    created_at: datetime
