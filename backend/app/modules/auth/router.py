"""Authentication, MFA, CSRF, and session management API routes."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import generate_opaque_token
from app.db.session import get_db
from app.modules.auth.dependencies import AuthContextDep
from app.modules.auth.schemas import (
    AuthResponse,
    CsrfTokenResponse,
    LoginMfaRequiredResponse,
    LoginRequest,
    MfaCodeRequest,
    MfaDisableRequest,
    MfaLoginVerifyRequest,
    MfaSetupResponse,
    MfaStatusResponse,
    RegisterRequest,
    RegisterViaInviteRequest,
    SessionInfoResponse,
)
from app.modules.auth.service import AuthService

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

DbSessionDep = Annotated[Session, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings)]


def _set_session_and_csrf_cookies(
    response: Response, raw_token: str, settings: Settings
) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=settings.is_production,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    csrf_token = generate_opaque_token()
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        httponly=False,
        samesite="lax",
        secure=settings.is_production,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )


def _clear_session_and_csrf_cookies(response: Response, settings: Settings) -> None:
    for cookie_name, http_only in (
        (settings.session_cookie_name, True),
        (settings.csrf_cookie_name, False),
    ):
        response.delete_cookie(
            key=cookie_name,
            httponly=http_only,
            samesite="lax",
            secure=settings.is_production,
            path="/",
        )


@router.get("/csrf", response_model=CsrfTokenResponse)
def get_csrf_token(
    request: Request,
    response: Response,
    settings: SettingsDep,
) -> CsrfTokenResponse:
    """Return or issue a double-submit CSRF cookie for browser clients."""
    existing = request.cookies.get(settings.csrf_cookie_name)
    token = existing or generate_opaque_token()
    if not existing:
        response.set_cookie(
            key=settings.csrf_cookie_name,
            value=token,
            httponly=False,
            samesite="lax",
            secure=settings.is_production,
            max_age=settings.session_ttl_hours * 3600,
            path="/",
        )
    return CsrfTokenResponse(csrf_token=token)


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: DbSessionDep,
    settings: SettingsDep,
) -> AuthResponse:
    """Register a new individual user account and start an authenticated session."""
    service = AuthService(db, settings)
    auth_response, raw_token = service.register_user(
        email=str(payload.email),
        full_name=payload.full_name,
        password=payload.password,
        user_agent=request.headers.get("user-agent"),
        ip_address=request.client.host if request.client else None,
    )
    _set_session_and_csrf_cookies(response, raw_token, settings)
    return auth_response


@router.post(
    "/register-invite",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_via_invite(
    payload: RegisterViaInviteRequest,
    request: Request,
    response: Response,
    db: DbSessionDep,
    settings: SettingsDep,
) -> AuthResponse:
    """Register an account using a valid family invitation token and join the family."""
    service = AuthService(db, settings)
    auth_response, raw_token = service.register_via_invitation(
        token=payload.token,
        full_name=payload.full_name,
        password=payload.password,
        user_agent=request.headers.get("user-agent"),
        ip_address=request.client.host if request.client else None,
    )
    _set_session_and_csrf_cookies(response, raw_token, settings)
    return auth_response


@router.post("/login", response_model=AuthResponse | LoginMfaRequiredResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: DbSessionDep,
    settings: SettingsDep,
) -> AuthResponse | LoginMfaRequiredResponse:
    """Authenticate with email/password; returns MFA challenge if enabled, else sets session."""
    service = AuthService(db, settings)
    result, raw_token = service.login(
        email=str(payload.email),
        password=payload.password,
        user_agent=request.headers.get("user-agent"),
        ip_address=request.client.host if request.client else None,
    )
    if raw_token is not None:
        _set_session_and_csrf_cookies(response, raw_token, settings)
    return result


@router.post("/login/mfa", response_model=AuthResponse)
def login_mfa(
    payload: MfaLoginVerifyRequest,
    request: Request,
    response: Response,
    db: DbSessionDep,
    settings: SettingsDep,
) -> AuthResponse:
    """Verify TOTP code for an MFA login challenge and issue session cookies."""
    auth_response, raw_token = AuthService(db, settings).complete_mfa_login(
        mfa_challenge_token=payload.mfa_challenge_token,
        code=payload.code,
        user_agent=request.headers.get("user-agent"),
        ip_address=request.client.host if request.client else None,
    )
    _set_session_and_csrf_cookies(response, raw_token, settings)
    return auth_response


@router.post("/mfa/setup", response_model=MfaSetupResponse)
def setup_mfa(
    auth: AuthContextDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> MfaSetupResponse:
    """Generate a TOTP secret and provisioning URI for the authenticated user."""
    return AuthService(db, settings).setup_mfa(user=auth.user)


@router.post("/mfa/verify-setup", response_model=MfaStatusResponse)
def verify_mfa_setup(
    payload: MfaCodeRequest,
    auth: AuthContextDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> MfaStatusResponse:
    """Verify initial TOTP code and enable MFA."""
    return AuthService(db, settings).verify_mfa_setup(user=auth.user, code=payload.code)


@router.post("/mfa/disable", response_model=MfaStatusResponse)
def disable_mfa(
    payload: MfaDisableRequest,
    auth: AuthContextDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> MfaStatusResponse:
    """Disable TOTP MFA after verifying current password and TOTP code."""
    return AuthService(db, settings).disable_mfa(
        user=auth.user, password=payload.password, code=payload.code
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    response: Response,
    auth: AuthContextDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> None:
    """Revoke the current session and clear session/CSRF cookies."""
    AuthService(db, settings).logout(auth.session)
    _clear_session_and_csrf_cookies(response, settings)


@router.get("/sessions", response_model=list[SessionInfoResponse])
def list_sessions(
    auth: AuthContextDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> list[SessionInfoResponse]:
    """List active sessions belonging to the current user."""
    return AuthService(db, settings).list_active_sessions(
        user=auth.user,
        current_session=auth.session,
    )


@router.post("/sessions/revoke-others")
def revoke_other_sessions(
    auth: AuthContextDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> dict[str, int]:
    """Revoke all active sessions except the current one."""
    count = AuthService(db, settings).revoke_other_sessions(
        user=auth.user, current_session=auth.session
    )
    return {"revoked_count": count}


@router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_session(
    session_id: uuid.UUID,
    response: Response,
    auth: AuthContextDep,
    db: DbSessionDep,
    settings: SettingsDep,
) -> None:
    """Revoke one of the current user's active sessions."""
    AuthService(db, settings).revoke_session_by_id(user=auth.user, session_id=session_id)
    if session_id == auth.session.id:
        _clear_session_and_csrf_cookies(response, settings)
