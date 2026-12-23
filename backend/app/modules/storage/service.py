"""Self-hosted encrypted binary blob storage with randomized object identifiers."""

import hashlib
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from fastapi import status

from app.core.exceptions import AppError

_OBJECT_KEY_PATTERN = re.compile(r"^[0-9a-f]{32}\.bin$")


@dataclass(frozen=True)
class StoredBlob:
    """Metadata returned after persisting an encrypted binary object."""

    object_key: str
    size_bytes: int
    sha256_hex: str


class LocalBlobStorage:
    """
    Filesystem-backed encrypted blob store.

    Files are stored under randomized UUID hex names with no original filenames,
    no public HTTP access, atomic writes, and SHA-256 integrity verification.
    """

    def __init__(self, root_path: str) -> None:
        self.root = Path(root_path).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _resolve_safe_path(self, object_key: str) -> Path:
        if not _OBJECT_KEY_PATTERN.match(object_key):
            raise AppError(
                "Invalid storage object identifier.",
                code="invalid_storage_key",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        shard_dir = self.root / object_key[:2]
        target = (shard_dir / object_key).resolve()
        if not target.is_relative_to(self.root):
            raise AppError(
                "Invalid storage path.",
                code="invalid_storage_path",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        return target

    def put_encrypted_blob(self, data: bytes, *, expected_sha256: str) -> StoredBlob:
        """Persist encrypted bytes atomically and verify SHA-256 checksum."""
        computed_sha256 = hashlib.sha256(data).hexdigest()
        if computed_sha256 != expected_sha256.lower():
            raise AppError(
                "Uploaded encrypted file failed SHA-256 integrity verification.",
                code="checksum_mismatch",
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        object_key = f"{uuid.uuid4().hex}.bin"
        target_path = self._resolve_safe_path(object_key)
        target_path.parent.mkdir(parents=True, exist_ok=True)

        tmp_path = target_path.with_suffix(".tmp")
        try:
            with open(tmp_path, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target_path)
        except OSError as exc:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise AppError(
                "Failed to persist encrypted file to storage.",
                code="storage_write_failed",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            ) from exc

        return StoredBlob(
            object_key=object_key,
            size_bytes=len(data),
            sha256_hex=computed_sha256,
        )

    def read_encrypted_blob(self, object_key: str, *, expected_sha256: str) -> bytes:
        """Read encrypted bytes from storage and verify integrity against expected SHA-256."""
        target_path = self._resolve_safe_path(object_key)
        if not target_path.is_file():
            raise AppError(
                "Encrypted document object is missing from storage.",
                code="storage_object_missing",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        data = target_path.read_bytes()
        computed_sha256 = hashlib.sha256(data).hexdigest()
        if computed_sha256 != expected_sha256.lower():
            raise AppError(
                "Stored encrypted object failed integrity verification.",
                code="storage_integrity_error",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        return data

    def delete_blob(self, object_key: str) -> None:
        """Permanently delete a stored encrypted object if present."""
        target_path = self._resolve_safe_path(object_key)
        target_path.unlink(missing_ok=True)
