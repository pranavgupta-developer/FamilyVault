"""Health-check and system information endpoints."""

import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Response, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import check_database_health, get_db
from app.modules.auth.models import UserSession

router = APIRouter(tags=["health"])
_STARTED_AT = time.monotonic()

SettingsDep = Annotated[Settings, Depends(get_settings)]
DbSessionDep = Annotated[Session, Depends(get_db)]


class LivenessResponse(BaseModel):
    """Response schema for basic process liveness probe."""

    status: Literal["ok"]
    service: str
    version: str
    environment: str


class ReadinessResponse(BaseModel):
    """Response schema for database connectivity readiness probe."""

    status: Literal["ready", "not_ready"]
    database: Literal["connected", "disconnected"]


class SystemInfoResponse(BaseModel):
    """Non-sensitive system metadata exposed to the client UI."""

    name: str
    version: str
    environment: str
    phase: int
    e2ee_architecture: str


@router.get("/health", response_model=LivenessResponse)
def liveness(settings: SettingsDep) -> LivenessResponse:
    """Return 200 OK when the API process is alive."""
    return LivenessResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
    )


@router.get("/health/ready", response_model=ReadinessResponse)
def readiness(response: Response, db: DbSessionDep) -> ReadinessResponse:
    """Verify PostgreSQL/database connectivity before reporting ready."""
    if check_database_health(db):
        return ReadinessResponse(status="ready", database="connected")

    response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return ReadinessResponse(status="not_ready", database="disconnected")


class SystemMetricsResponse(BaseModel):
    """Non-sensitive operational metrics for home-server monitoring."""

    status: Literal["ok", "degraded"]
    environment: str
    phase: int
    uptime_seconds: float
    database: Literal["connected", "disconnected"]
    storage_blob_count: int
    storage_total_bytes: int
    active_sessions: int


@router.get("/health/metrics", response_model=SystemMetricsResponse)
def system_metrics(
    response: Response, db: DbSessionDep, settings: SettingsDep
) -> SystemMetricsResponse:
    """Return non-sensitive operational metrics (no PII, filenames, or secrets)."""
    db_ok = check_database_health(db)
    active_sessions = 0
    if db_ok:
        now = datetime.now(UTC)
        active_sessions = int(
            db.scalar(
                select(func.count())
                .select_from(UserSession)
                .where(UserSession.revoked_at.is_(None), UserSession.expires_at > now)
            )
            or 0
        )
    else:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    storage_root = Path(settings.storage_local_path)
    blob_count = 0
    total_bytes = 0
    if storage_root.exists():
        for entry in storage_root.rglob("*.bin"):
            if entry.is_file():
                blob_count += 1
                total_bytes += entry.stat().st_size

    return SystemMetricsResponse(
        status="ok" if db_ok else "degraded",
        environment=settings.app_env,
        phase=10,
        uptime_seconds=round(time.monotonic() - _STARTED_AT, 2),
        database="connected" if db_ok else "disconnected",
        storage_blob_count=blob_count,
        storage_total_bytes=total_bytes,
        active_sessions=active_sessions,
    )


@router.get("/api/v1/info", response_model=SystemInfoResponse)
def system_info(settings: SettingsDep) -> SystemInfoResponse:
    """Return non-sensitive application status metadata."""
    return SystemInfoResponse(
        name=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        phase=10,
        e2ee_architecture="client-side-ecdh-p256-aes-256-gcm-v1",
    )
