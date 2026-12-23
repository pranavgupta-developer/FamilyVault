"""Application configuration loaded from environment variables."""

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_SECRETS = frozenset(
    {
        "replace_with_a_strong_32_plus_char_server_secret",
        "change_me_to_a_strong_random_password",
    }
)


def _read_secret_file(path_str: str | None) -> str | None:
    """Load and strip a secret stored in a mounted Docker secret file."""
    if not path_str:
        return None
    secret_path = Path(path_str)
    if not secret_path.is_file():
        raise ValueError(f"Configured secret file does not exist: {path_str}")
    return secret_path.read_text(encoding="utf-8").strip()


class Settings(BaseSettings):
    """Typed application settings loaded from environment or .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "FamilyVault"
    app_env: Literal["development", "test", "production"] = "development"
    app_version: str = "0.1.0"
    debug: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://localhost:3000"]
    )
    trusted_hosts: list[str] = Field(
        default_factory=lambda: ["localhost", "127.0.0.1", "testserver", "backend"]
    )
    trust_proxy_headers: bool = True

    database_url: str = Field(
        default="sqlite:///./familyvault_dev.db",
        description="SQLAlchemy database connection URL.",
    )

    storage_backend: Literal["local"] = "local"
    storage_local_path: str = "./storage_data"
    max_upload_size_bytes: int = Field(default=26_214_400, ge=1024)
    default_user_storage_quota_bytes: int = Field(default=1_073_741_824, ge=1024)

    session_cookie_name: str = "familyvault_session"
    csrf_cookie_name: str = "familyvault_csrf"
    csrf_protection_enabled: bool = True
    session_ttl_hours: int = Field(default=24, ge=1, le=720)
    invitation_ttl_hours: int = Field(default=72, ge=1, le=720)
    allow_self_registration: bool = True
    server_secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    server_secret_key_file: str | None = None
    mfa_challenge_ttl_minutes: int = Field(default=5, ge=1, le=30)

    worker_interval_seconds: int = Field(default=3600, ge=60, le=86400)
    backup_output_dir: str = "./backups"
    backup_retention_count: int = Field(default=14, ge=1, le=365)
    backup_retention_daily: int = Field(default=7, ge=1, le=365)
    backup_retention_weekly: int = Field(default=4, ge=0, le=52)
    backup_retention_monthly: int = Field(default=6, ge=0, le=60)
    backup_passphrase: str = ""
    backup_passphrase_file: str | None = None

    rate_limit_enabled: bool = True
    rate_limit_auth_max_requests: int = Field(default=15, ge=1)
    rate_limit_auth_window_seconds: int = Field(default=60, ge=1)
    rate_limit_api_max_requests: int = Field(default=180, ge=1)
    rate_limit_api_window_seconds: int = Field(default=60, ge=1)

    expiration_reminder_days: int = Field(default=30, ge=1, le=365)
    smtp_enabled: bool = False
    smtp_host: str = "localhost"
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from_email: str = "noreply@familyvault.local"
    smtp_use_tls: bool = True

    @field_validator("cors_origins", "trusted_hosts", mode="before")
    @classmethod
    def parse_comma_separated_list(cls, value: str | list[str]) -> list[str]:
        """Allow comma-separated origins or hostnames in environment variables."""
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @model_validator(mode="after")
    def load_file_secrets_and_validate_production(self) -> "Settings":
        """Load optional Docker secret files and validate production secrets."""
        file_server_secret = _read_secret_file(self.server_secret_key_file)
        if file_server_secret is not None:
            self.server_secret_key = file_server_secret

        file_backup_passphrase = _read_secret_file(self.backup_passphrase_file)
        if file_backup_passphrase is not None:
            self.backup_passphrase = file_backup_passphrase

        if self.app_env == "production":
            if (
                len(self.server_secret_key) < 32
                or self.server_secret_key in _PLACEHOLDER_SECRETS
            ):
                raise ValueError(
                    "SERVER_SECRET_KEY must be an explicit non-placeholder secret "
                    "of at least 32 characters in production."
                )
            if self.debug:
                raise ValueError("DEBUG must be false in production.")
        return self

    @property
    def is_production(self) -> bool:
        """Return True when running in production mode."""
        return self.app_env == "production"


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
