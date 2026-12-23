"""Encrypted off-site backup archive builder and verifier (Argon2id + AES-256-GCM)."""

import io
import os
import secrets
import tarfile
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import status

from app.core.exceptions import AppError

_BACKUP_MAGIC = b"FVBKP01\x01"  # 7B magic + 1B version
_SALT_BYTES = 16
_NONCE_BYTES = 12
_KEY_BYTES = 32
_ARGON2_TIME = 3
_ARGON2_MEM_KIB = 65536
_ARGON2_PARALLELISM = 1


def _derive_backup_key(passphrase: str, salt: bytes, *, mem_kib: int = _ARGON2_MEM_KIB) -> bytes:
    if len(passphrase) < 12:
        raise AppError(
            "Backup encryption passphrase must be at least 12 characters.",
            code="weak_backup_passphrase",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=_ARGON2_TIME,
        memory_cost=mem_kib,
        parallelism=_ARGON2_PARALLELISM,
        hash_len=_KEY_BYTES,
        type=Type.ID,
    )


def create_encrypted_backup_bytes(
    *,
    source_paths: dict[str, Path],
    passphrase: str,
    mem_kib: int = _ARGON2_MEM_KIB,
) -> bytes:
    """
    Archive the provided files/directories into a gzipped tar stream and encrypt
    it with Argon2id + AES-256-GCM (FVBKP01 format) for off-site backup storage.
    """
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w:gz") as tar:
        for arc_name, path in source_paths.items():
            if path.exists():
                tar.add(path, arcname=arc_name)

    salt = secrets.token_bytes(_SALT_BYTES)
    nonce = secrets.token_bytes(_NONCE_BYTES)
    key = _derive_backup_key(passphrase, salt, mem_kib=mem_kib)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, tar_buffer.getvalue(), _BACKUP_MAGIC)
    return _BACKUP_MAGIC + salt + nonce + ciphertext


def restore_encrypted_backup_bytes(
    *,
    encrypted_backup: bytes,
    passphrase: str,
    destination_dir: Path,
    mem_kib: int = _ARGON2_MEM_KIB,
) -> list[str]:
    """
    Verify and decrypt an FVBKP01 backup archive, safely extracting contents
    into destination_dir (rejecting any path traversal entries).
    """
    min_len = len(_BACKUP_MAGIC) + _SALT_BYTES + _NONCE_BYTES + 16
    if len(encrypted_backup) < min_len or not encrypted_backup.startswith(_BACKUP_MAGIC):
        raise AppError(
            "Invalid or corrupted encrypted backup archive.",
            code="invalid_backup_format",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    offset = len(_BACKUP_MAGIC)
    salt = encrypted_backup[offset : offset + _SALT_BYTES]
    nonce = encrypted_backup[offset + _SALT_BYTES : offset + _SALT_BYTES + _NONCE_BYTES]
    ciphertext = encrypted_backup[offset + _SALT_BYTES + _NONCE_BYTES :]

    key = _derive_backup_key(passphrase, salt, mem_kib=mem_kib)
    aesgcm = AESGCM(key)
    try:
        tar_bytes = aesgcm.decrypt(nonce, ciphertext, _BACKUP_MAGIC)
    except InvalidTag as exc:
        raise AppError(
            "Backup decryption failed: wrong passphrase or tampered archive.",
            code="backup_decryption_failed",
            status_code=status.HTTP_400_BAD_REQUEST,
        ) from exc

    dest_root = destination_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        for member in tar.getmembers():
            member_path = (dest_root / member.name).resolve()
            if not member_path.is_relative_to(dest_root):
                raise AppError(
                    "Unsafe path detected inside backup archive.",
                    code="unsafe_backup_path",
                    status_code=status.HTTP_400_BAD_REQUEST,
                )
            if member.issym() or member.islnk():
                raise AppError(
                    "Symbolic links are not permitted in backup archives.",
                    code="unsafe_backup_symlink",
                    status_code=status.HTTP_400_BAD_REQUEST,
                )
        tar.extractall(dest_root, filter="data")
        extracted = [m.name for m in tar.getmembers() if m.isfile()]

    return [os.path.normpath(p) for p in extracted]
