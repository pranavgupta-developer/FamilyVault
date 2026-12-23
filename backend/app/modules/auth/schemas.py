"""Pydantic schemas for authentication and session management."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field, field_validator


def _validate_password_strength(value: str) -> str:
    if len(value) < 12:
        raise ValueError("Password must be at least 12 characters long.")
    if len(value) > 128:
        raise ValueError("Password must not exceed 128 characters.")
    if value.strip() != value or not any(c.isalpha() for c in value) or not any(
        c.isdigit() for c in value
    ):
        raise ValueError(
            "Password must include letters and numbers and cannot start or end with spaces."
        )
    return value


class RegisterRequest(BaseModel):
    """Individual account registration payload."""

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def check_password(cls, value: str) -> str:
        return _validate_password_strength(value)


class RegisterViaInviteRequest(BaseModel):
    """Registration payload when creating an account from a family invitation."""

    token: str = Field(min_length=16, max_length=256)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def check_password(cls, value: str) -> str:
        return _validate_password_strength(value)


class LoginRequest(BaseModel):
    """Email and password login payload."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class SessionInfoResponse(BaseModel):
    """Non-sensitive metadata for an active user session."""

    id: uuid.UUID
    user_agent: str | None
    ip_address: str | None
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    is_current: bool


class AuthResponse(BaseModel):
    """Response returned after successful registration or login."""

    mfa_required: Literal[False] = False
    user_id: uuid.UUID
    email: EmailStr
    full_name: str
    session_id: uuid.UUID
    expires_at: datetime
    joined_family_id: uuid.UUID | None = None


class LoginMfaRequiredResponse(BaseModel):
    """Response returned when password succeeds but TOTP MFA verification is required."""

    mfa_required: Literal[True] = True
    mfa_challenge_token: str
    expires_at: datetime


class MfaLoginVerifyRequest(BaseModel):
    """Second-factor TOTP verification during login."""

    mfa_challenge_token: str = Field(min_length=16, max_length=256)
    code: str = Field(pattern=r"^\d{6}$")


class MfaSetupResponse(BaseModel):
    """Returned once when enrolling TOTP MFA."""

    secret: str
    otpauth_uri: str


class MfaCodeRequest(BaseModel):
    """6-digit TOTP code confirmation."""

    code: str = Field(pattern=r"^\d{6}$")


class MfaDisableRequest(BaseModel):
    """Password + TOTP confirmation required to disable MFA."""

    password: str = Field(min_length=1, max_length=128)
    code: str = Field(pattern=r"^\d{6}$")


class MfaStatusResponse(BaseModel):
    """Current MFA status."""

    mfa_enabled: bool


class CsrfTokenResponse(BaseModel):
    """CSRF token payload matching the familyvault_csrf cookie."""

    csrf_token: str
