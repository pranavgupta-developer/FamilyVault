"""Privacy-preserving SMTP email alert sender."""

import logging
import smtplib
from email.message import EmailMessage

from app.core.config import Settings

logger = logging.getLogger(__name__)


class EmailNotifier:
    """
    Sends generic expiration reminder emails without leaking document metadata or contents.
    """

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def send_expiration_digest(self, *, recipient_email: str, reminder_count: int) -> bool:
        """
        Send a generic alert prompting the user to sign in to FamilyVault.
        Returns True if sent, False if SMTP is disabled or delivery fails gracefully.
        """
        if not self.settings.smtp_enabled or reminder_count <= 0:
            return False

        msg = EmailMessage()
        msg["Subject"] = "FamilyVault: Document Renewal Reminder"
        msg["From"] = self.settings.smtp_from_email
        msg["To"] = recipient_email
        msg.set_content(
            f"You have {reminder_count} new document expiration reminder(s) in FamilyVault.\n\n"
            "For your privacy, document titles and contents are never included in email alerts.\n"
            "Please sign in to your FamilyVault server to review your notification dashboard."
        )

        try:
            with smtplib.SMTP(self.settings.smtp_host, self.settings.smtp_port, timeout=10) as smtp:
                if self.settings.smtp_use_tls:
                    smtp.starttls()
                if self.settings.smtp_username and self.settings.smtp_password:
                    smtp.login(self.settings.smtp_username, self.settings.smtp_password)
                smtp.send_message(msg)
            return True
        except OSError as exc:
            logger.warning(
                "Failed to send SMTP expiration alert",
                extra={"error_type": type(exc).__name__},
            )
            return False
