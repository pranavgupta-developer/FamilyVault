"""Pydantic schemas for identity key backups, rotation, and public-key sharing."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class Argon2idParamsSchema(BaseModel):
    """Validated client Argon2id parameters stored alongside the wrapped backup."""

    m: int = Field(ge=1024, le=1048576)
    t: int = Field(ge=1, le=32)
    p: int = Field(ge=1, le=16)
    dkLen: int = Field(ge=32, le=64)


class PassphraseBackupSchema(BaseModel):
    """Encrypted private key wrapped under an Argon2id-derived passphrase KEK."""

    version: Literal[1]
    alg: Literal["AES-256-GCM"]
    iv: str = Field(min_length=16, max_length=64)
    ciphertext: str = Field(min_length=32, max_length=4096)
    salt: str = Field(min_length=16, max_length=128)
    kdf: Literal["argon2id"]
    kdfParams: Argon2idParamsSchema


class RecoveryBackupSchema(BaseModel):
    """Encrypted private key wrapped under a recovery-code HKDF KEK."""

    version: Literal[1]
    alg: Literal["AES-256-GCM"]
    iv: str = Field(min_length=16, max_length=64)
    ciphertext: str = Field(min_length=32, max_length=4096)
    salt: str = Field(min_length=16, max_length=128)
    kdf: Literal["hkdf-sha256"]


class IdentityKeyUploadRequest(BaseModel):
    """Upload initial or rotated identity key pair + encrypted backups."""

    key_version: int = Field(ge=1, le=10000)
    algorithm: Literal["ECDH-P256-HKDF-SHA256-AES256GCM"]
    public_key_spki_b64: str = Field(min_length=32, max_length=2048)
    encrypted_private_key_passphrase: PassphraseBackupSchema
    encrypted_private_key_recovery: RecoveryBackupSchema


class PassphraseBackupUpdateRequest(BaseModel):
    """Re-wrapped passphrase backup uploaded after client-side recovery."""

    encrypted_private_key_passphrase: PassphraseBackupSchema


class IdentityKeyBundleResponse(BaseModel):
    """Active key bundle returned only to the key's owner."""

    id: uuid.UUID
    user_id: uuid.UUID
    key_version: int
    algorithm: str
    public_key_spki_b64: str
    encrypted_private_key_passphrase: PassphraseBackupSchema
    encrypted_private_key_recovery: RecoveryBackupSchema
    status: str
    created_at: datetime


class IdentityKeyHistoryItem(BaseModel):
    """Non-secret key version history metadata."""

    id: uuid.UUID
    key_version: int
    algorithm: str
    status: str
    created_at: datetime
    revoked_at: datetime | None


class PublicIdentityKeyResponse(BaseModel):
    """Public key metadata exposed to authorized family members for DEK wrapping."""

    user_id: uuid.UUID
    key_version: int
    algorithm: str
    public_key_spki_b64: str


class FamilyMemberPublicKeyItem(BaseModel):
    """Active family member paired with their E2EE public key (if initialized)."""

    user_id: uuid.UUID
    full_name: str
    email: str
    role: str
    key_version: int | None = None
    algorithm: str | None = None
    public_key_spki_b64: str | None = None
