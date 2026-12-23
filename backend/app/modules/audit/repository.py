"""Repository for immutable AuditLog entries."""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.logging import redact_sensitive_data
from app.modules.audit.models import AuditLog


class AuditRepository:
    """Encapsulates SQL queries for security audit logs."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def record(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: str | None = None,
        user_id: uuid.UUID | None = None,
        family_id: uuid.UUID | None = None,
        outcome: str = "success",
        ip_address: str | None = None,
        user_agent: str | None = None,
        details: dict | None = None,
    ) -> AuditLog:
        sanitized_details = redact_sensitive_data(details or {})
        entry = AuditLog(
            user_id=user_id,
            family_id=family_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            ip_address=ip_address[:64] if ip_address else None,
            user_agent=user_agent[:512] if user_agent else None,
            details=sanitized_details if isinstance(sanitized_details, dict) else {},
        )
        self.db.add(entry)
        self.db.flush()
        return entry

    def list_for_user(self, user_id: uuid.UUID, *, limit: int = 100) -> list[AuditLog]:
        stmt = (
            select(AuditLog)
            .where(AuditLog.user_id == user_id)
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
        )
        return list(self.db.scalars(stmt).all())

    def list_for_family(self, family_id: uuid.UUID, *, limit: int = 100) -> list[AuditLog]:
        stmt = (
            select(AuditLog)
            .where(AuditLog.family_id == family_id)
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
        )
        return list(self.db.scalars(stmt).all())
