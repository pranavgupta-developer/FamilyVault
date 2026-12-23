"""API routes for querying personal and family-admin audit history."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.modules.audit.repository import AuditRepository
from app.modules.audit.schemas import AuditLogResponse
from app.modules.auth.dependencies import CurrentUserDep
from app.modules.families.dependencies import FamilyAdminDep

router = APIRouter(prefix="/api/v1", tags=["audit"])

DbSessionDep = Annotated[Session, Depends(get_db)]


@router.get("/audit-logs", response_model=list[AuditLogResponse])
def list_my_audit_logs(
    current_user: CurrentUserDep,
    db: DbSessionDep,
    limit: Annotated[int, Query(ge=1, le=250)] = 100,
) -> list[AuditLogResponse]:
    """Return security audit events associated with the current user."""
    rows = AuditRepository(db).list_for_user(current_user.id, limit=limit)
    return [AuditLogResponse.model_validate(r) for r in rows]


@router.get("/families/{family_id}/audit-logs", response_model=list[AuditLogResponse])
def list_family_audit_logs(
    ctx: FamilyAdminDep,
    db: DbSessionDep,
    limit: Annotated[int, Query(ge=1, le=250)] = 100,
) -> list[AuditLogResponse]:
    """Return family-scoped audit events (family administrator only; contains no secrets)."""
    rows = AuditRepository(db).list_for_family(ctx.family.id, limit=limit)
    return [AuditLogResponse.model_validate(r) for r in rows]
