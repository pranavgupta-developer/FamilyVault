"""FastAPI application factory and middleware setup."""

import logging
import secrets
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.health import router as health_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, request_id_ctx
from app.core.rate_limit import SlidingWindowRateLimiter
from app.modules.audit.router import router as audit_router
from app.modules.auth.router import router as auth_router
from app.modules.devices.router import router as devices_router
from app.modules.documents.router import router as documents_router
from app.modules.families.router import router as families_router
from app.modules.keys.router import router as keys_router
from app.modules.notifications.router import router as notifications_router
from app.modules.sharing.router import router as sharing_router
from app.modules.users.router import router as users_router

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Log application startup and shutdown events cleanly."""
    settings: Settings = app.state.settings
    logger.info(
        "Starting FamilyVault backend",
        extra={"app_env": settings.app_env, "version": settings.app_version},
    )
    yield
    logger.info("Shutting down FamilyVault backend")


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create and configure a FastAPI application instance."""
    settings = settings_override or get_settings()
    configure_logging(settings.log_level)

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        debug=settings.debug,
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None if settings.is_production else "/redoc",
        lifespan=lifespan,
    )
    app.state.settings = settings
    if settings_override is not None:
        app.dependency_overrides[get_settings] = lambda: settings_override

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-CSRF-Token"],
    )
    if "*" not in settings.trusted_hosts:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.trusted_hosts)

    rate_limiter = SlidingWindowRateLimiter()
    _AUTH_RATE_LIMITED_PATHS = frozenset(
        {
            "/api/v1/auth/login",
            "/api/v1/auth/login/mfa",
            "/api/v1/auth/register",
            "/api/v1/auth/register-invite",
        }
    )

    @app.middleware("http")
    async def security_hardening_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        token = request_id_ctx.set(req_id)
        start_time = time.perf_counter()
        cf_connecting_ip = request.headers.get("CF-Connecting-IP", "").strip()
        forwarded_for = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        real_ip = request.headers.get("X-Real-IP", "").strip()
        if settings.trust_proxy_headers and (cf_connecting_ip or real_ip or forwarded_for):
            client_ip = cf_connecting_ip or real_ip or forwarded_for
        else:
            client_ip = request.client.host if request.client else "unknown"
        path = request.url.path

        try:
            # 1. Sliding-window rate limiting
            if settings.rate_limit_enabled and path.startswith("/api/"):
                is_auth = path in _AUTH_RATE_LIMITED_PATHS
                allowed, retry_after = rate_limiter.check_and_record(
                    bucket="auth" if is_auth else "api",
                    client_key=client_ip,
                    max_requests=(
                        settings.rate_limit_auth_max_requests
                        if is_auth
                        else settings.rate_limit_api_max_requests
                    ),
                    window_seconds=(
                        settings.rate_limit_auth_window_seconds
                        if is_auth
                        else settings.rate_limit_api_window_seconds
                    ),
                )
                if not allowed:
                    return JSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        headers={
                            "Retry-After": str(retry_after),
                            "X-Request-ID": req_id,
                        },
                        content={
                            "error": {
                                "code": "rate_limit_exceeded",
                                "message": "Too many requests. Please wait before retrying.",
                                "request_id": req_id,
                            }
                        },
                    )

            # 2. Double-submit CSRF check on cookie-authenticated unsafe requests
            if (
                settings.csrf_protection_enabled
                and request.method in {"POST", "PUT", "PATCH", "DELETE"}
                and settings.session_cookie_name in request.cookies
            ):
                csrf_cookie = request.cookies.get(settings.csrf_cookie_name, "")
                csrf_header = request.headers.get("X-CSRF-Token", "")
                if (
                    not csrf_cookie
                    or not csrf_header
                    or not secrets.compare_digest(csrf_cookie, csrf_header)
                ):
                    return JSONResponse(
                        status_code=status.HTTP_403_FORBIDDEN,
                        headers={"X-Request-ID": req_id},
                        content={
                            "error": {
                                "code": "csrf_validation_failed",
                                "message": "CSRF token validation failed.",
                                "request_id": req_id,
                            }
                        },
                    )

            response = await call_next(request)
        finally:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            logger.info(
                "HTTP request handled",
                extra={
                    "method": request.method,
                    "path": path,
                    "duration_ms": duration_ms,
                },
            )
            request_id_ctx.reset(token)

        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' blob: data:; frame-src 'self' blob:; "
            "style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        return response

    register_exception_handlers(app)
    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(users_router)
    app.include_router(families_router)
    app.include_router(keys_router)
    app.include_router(devices_router)
    app.include_router(documents_router)
    app.include_router(sharing_router)
    app.include_router(notifications_router)
    app.include_router(audit_router)
    return app


app = create_app()
