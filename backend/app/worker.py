"""Background maintenance worker for expiration reminders and session/challenge cleanup."""

import argparse
import logging
import signal
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.logging import configure_logging
from app.db.session import SessionLocal
from app.modules.auth.models import MfaChallenge, UserSession
from app.modules.notifications.service import NotificationService
from app.modules.users.models import User

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class WorkerCycleResult:
    """Non-sensitive summary of a background maintenance pass."""

    users_checked: int
    notifications_generated: int
    emails_sent: int
    expired_sessions_pruned: int
    expired_challenges_pruned: int


def run_worker_cycle(db: Session, settings: Settings) -> WorkerCycleResult:
    """Execute one maintenance cycle: expiration reminders + expired auth cleanup."""
    now = datetime.now(UTC)
    active_users = list(db.scalars(select(User).where(User.is_active.is_(True))).all())

    notif_service = NotificationService(db, settings)
    notifications_generated = 0
    emails_sent = 0
    for user in active_users:
        outcome = notif_service.check_expirations_for_user(user=user)
        notifications_generated += outcome.generated_count
        emails_sent += outcome.emailed_count

    session_cutoff = now - timedelta(days=7)
    pruned_sessions = db.execute(
        delete(UserSession).where(
            (UserSession.expires_at < session_cutoff)
            | (
                UserSession.revoked_at.is_not(None)
                & (UserSession.revoked_at < session_cutoff)
            )
        )
    )
    pruned_challenges = db.execute(
        delete(MfaChallenge).where(
            (MfaChallenge.expires_at < now) | MfaChallenge.consumed_at.is_not(None)
        )
    )
    db.commit()

    result = WorkerCycleResult(
        users_checked=len(active_users),
        notifications_generated=notifications_generated,
        emails_sent=emails_sent,
        expired_sessions_pruned=int(pruned_sessions.rowcount or 0),
        expired_challenges_pruned=int(pruned_challenges.rowcount or 0),
    )
    logger.info(
        "Background worker cycle completed",
        extra={
            "users_checked": result.users_checked,
            "notifications_generated": result.notifications_generated,
            "emails_sent": result.emails_sent,
            "expired_sessions_pruned": result.expired_sessions_pruned,
            "expired_challenges_pruned": result.expired_challenges_pruned,
        },
    )
    return result


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for the standalone FamilyVault background worker."""
    parser = argparse.ArgumentParser(description="FamilyVault background maintenance worker")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single maintenance pass and exit cleanly.",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    configure_logging(settings.log_level)

    stop_requested = False

    def _handle_stop(signum: int, _frame: object) -> None:
        nonlocal stop_requested
        logger.info("Worker received shutdown signal", extra={"signal": signum})
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    logger.info(
        "Starting FamilyVault background worker",
        extra={"interval_seconds": settings.worker_interval_seconds, "once": args.once},
    )

    while not stop_requested:
        db = SessionLocal()
        try:
            run_worker_cycle(db, settings)
        except Exception as exc:  # noqa: BLE001 - keep worker resilient across transient DB blips
            logger.exception("Worker cycle failed", extra={"error_type": type(exc).__name__})
            db.rollback()
        finally:
            db.close()

        if args.once:
            break

        # Sleep in short increments so SIGTERM exits promptly
        for _ in range(settings.worker_interval_seconds):
            if stop_requested:
                break
            time.sleep(1)

    logger.info("FamilyVault background worker stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
