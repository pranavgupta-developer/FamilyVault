"""Central registry of ORM models for Alembic metadata discovery."""

from app.modules.audit.models import AuditLog
from app.modules.auth.models import MfaChallenge, UserSession
from app.modules.devices.models import UserDevice
from app.modules.documents.models import Document, DocumentKeyWrap
from app.modules.families.models import Family, FamilyInvitation, FamilyMembership
from app.modules.keys.models import UserIdentityKey
from app.modules.notifications.models import Notification
from app.modules.sharing.models import DocumentShare
from app.modules.users.models import User

__all__ = [
    "AuditLog",
    "Document",
    "DocumentKeyWrap",
    "DocumentShare",
    "Family",
    "FamilyInvitation",
    "FamilyMembership",
    "MfaChallenge",
    "Notification",
    "FamilyInvitation",
    "FamilyMembership",
    "User",
    "UserDevice",
    "UserIdentityKey",
    "UserSession",
]
