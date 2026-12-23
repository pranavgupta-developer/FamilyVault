"""Structured JSON logging with request correlation and secret redaction."""

import contextvars
import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

request_id_ctx: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "request_id", default=None
)

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "invite_token",
        "session_token",
        "authorization",
        "cookie",
        "private_key",
        "decryption_key",
        "encryption_key",
        "master_key",
        "recovery_key",
        "recovery_code",
        "passphrase",
        "wrapped_dek",
        "encrypted_private_key",
        "smtp_password",
        "mfa_secret",
        "mfa_challenge_token",
        "server_secret_key",
        "backup_passphrase",
        "database_url",
    }
)


def redact_sensitive_data(data: Any) -> Any:
    """Recursively mask sensitive dictionary keys before logging."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for key, value in data.items():
            if any(sensitive in str(key).lower() for sensitive in SENSITIVE_KEYS):
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = redact_sensitive_data(value)
        return sanitized
    if isinstance(data, list):
        return [redact_sensitive_data(item) for item in data]
    return data


class JsonFormatter(logging.Formatter):
    """Format log records as single-line structured JSON."""

    _RESERVED_ATTRS = frozenset(
        {
            "args",
            "asctime",
            "created",
            "exc_info",
            "exc_text",
            "filename",
            "funcName",
            "levelname",
            "levelno",
            "lineno",
            "module",
            "msecs",
            "message",
            "msg",
            "name",
            "pathname",
            "process",
            "processName",
            "relativeCreated",
            "stack_info",
            "thread",
            "threadName",
            "taskName",
        }
    )

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        req_id = request_id_ctx.get()
        if req_id:
            payload["request_id"] = req_id

        extra_fields = {
            k: v for k, v in record.__dict__.items() if k not in self._RESERVED_ATTRS
        }
        if extra_fields:
            payload["extra"] = redact_sensitive_data(extra_fields)

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str)


def configure_logging(log_level: str = "INFO") -> None:
    """Configure root and uvicorn loggers to emit structured JSON logs."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(log_level.upper())

    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(logger_name)
        uv_logger.handlers.clear()
        uv_logger.addHandler(handler)
        uv_logger.propagate = False
