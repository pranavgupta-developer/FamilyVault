"""Password hashing (Argon2id), opaque token generation, and server secret wrapping."""

import base64
import hashlib
import secrets
from datetime import UTC, datetime

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_password_hasher = PasswordHasher()
# Pre-computed Argon2id hash used to equalize timing when a login email does not exist.
_DUMMY_HASH = _password_hasher.hash("FamilyVault-Timing-Mitigation-Placeholder")


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_dummy_password(password: str) -> None:
    """Run an Argon2id verification against a dummy hash for missing users."""
    verify_password(password, _DUMMY_HASH)


def needs_rehash(password_hash: str) -> bool:
    """Check if an Argon2id hash should be upgraded to newer parameters."""
    return _password_hasher.check_needs_rehash(password_hash)


def generate_opaque_token() -> str:
    """Generate a 256-bit URL-safe random token for sessions or invitations."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Return the SHA-256 hex digest of an opaque token for database storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def normalize_email(email: str) -> str:
    """Normalize email addresses consistently for lookup and uniqueness."""
    return email.strip().lower()


def ensure_utc(dt: datetime) -> datetime:
    """Ensure datetimes from SQLite (naive) or PostgreSQL (aware) are UTC-aware."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _derive_fernet(server_secret_key: str, purpose: bytes) -> Fernet:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"familyvault-server-key-salt-v1",
        info=purpose,
    )
    derived = hkdf.derive(server_secret_key.encode("utf-8"))
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_server_secret(plaintext: str, server_secret_key: str) -> str:
    """Encrypt a server-managed auth secret (e.g., TOTP seed) at rest using Fernet."""
    fernet = _derive_fernet(server_secret_key, b"familyvault-mfa-secret-v1")
    return fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_server_secret(ciphertext: str, server_secret_key: str) -> str | None:
    """Decrypt a server-managed auth secret at rest, returning None if invalid."""
    fernet = _derive_fernet(server_secret_key, b"familyvault-mfa-secret-v1")
    try:
        return fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except InvalidToken:
        return None
