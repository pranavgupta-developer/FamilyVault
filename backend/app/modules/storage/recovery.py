"""Reliability, GFS retention, storage reconciliation, and disaster recovery helpers."""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import build_engine
from app.modules.documents.models import Document
from app.modules.storage.backup import restore_encrypted_backup_bytes


@dataclass(frozen=True)
class BackupManifestReport:
    """Integrity verification outcome for an extracted backup archive."""

    has_manifest: bool
    manifest_blob_count: int
    verified_blobs: int
    mismatched_blobs: list[str]
    missing_blobs: list[str]

    @property
    def is_valid(self) -> bool:
        return not self.mismatched_blobs and not self.missing_blobs


@dataclass(frozen=True)
class StorageHealthReport:
    """Cross-check summary comparing database Document records with on-disk ciphertexts."""

    total_documents: int
    healthy_blobs: int
    missing_blobs: list[tuple[str, str]]
    corrupted_blobs: list[tuple[str, str]]
    orphaned_blobs: list[str]

    @property
    def is_healthy(self) -> bool:
        return not self.missing_blobs and not self.corrupted_blobs


@dataclass(frozen=True)
class StorageHealResult:
    """Outcome of healing missing/corrupted blobs from an encrypted backup archive."""

    restored_keys: list[str]
    unrecoverable_keys: list[str]
    already_healthy: int


@dataclass(frozen=True)
class FullRestoreResult:
    """Summary returned after full database + encrypted storage restoration."""

    entries_extracted: int
    restored_blobs: int
    database_restored: bool
    storage_health: StorageHealthReport | None


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _atomic_copy_file(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.with_suffix(dest.suffix + ".tmp")
    shutil.copy2(src, tmp_path)
    with open(tmp_path, "rb") as handle:
        os.fsync(handle.fileno())
    os.replace(tmp_path, dest)


def build_backup_manifest(*, storage_dir: Path, database_type: str) -> dict[str, object]:
    """Build a zero-PII integrity manifest listing archived ciphertext blob digests."""
    blobs: dict[str, dict[str, object]] = {}
    total_bytes = 0
    if storage_dir.exists():
        for blob_path in sorted(storage_dir.rglob("*.bin")):
            if blob_path.is_file():
                rel_key = blob_path.name
                size = blob_path.stat().st_size
                total_bytes += size
                blobs[rel_key] = {
                    "sha256": _sha256_file(blob_path),
                    "size_bytes": size,
                }

    return {
        "manifest_version": 1,
        "created_at_utc": datetime.now(UTC).isoformat(),
        "database_type": database_type,
        "blob_count": len(blobs),
        "total_blob_bytes": total_bytes,
        "blobs": blobs,
    }


def verify_extracted_manifest(extracted_dir: Path) -> BackupManifestReport:
    """Verify every archived ciphertext file against manifest.json when present."""
    manifest_path = extracted_dir / "manifest.json"
    if not manifest_path.is_file():
        return BackupManifestReport(
            has_manifest=False,
            manifest_blob_count=0,
            verified_blobs=0,
            mismatched_blobs=[],
            missing_blobs=[],
        )

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    blobs_meta: dict[str, dict[str, object]] = manifest.get("blobs", {})
    storage_root = extracted_dir / "storage_data"

    verified = 0
    mismatched: list[str] = []
    missing: list[str] = []
    for object_key, meta in blobs_meta.items():
        candidate = storage_root / object_key[:2] / object_key
        if not candidate.is_file():
            missing.append(object_key)
            continue
        expected_sha = str(meta.get("sha256", "")).lower()
        actual_sha = _sha256_file(candidate)
        if actual_sha != expected_sha:
            mismatched.append(object_key)
        else:
            verified += 1

    return BackupManifestReport(
        has_manifest=True,
        manifest_blob_count=len(blobs_meta),
        verified_blobs=verified,
        mismatched_blobs=mismatched,
        missing_blobs=missing,
    )


def _archive_timestamp(archive_path: Path) -> datetime:
    stem = archive_path.stem
    if stem.startswith("familyvault-"):
        ts_part = stem.removeprefix("familyvault-")
        try:
            return datetime.strptime(ts_part, "%Y%m%d-%H%M%SZ").replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.fromtimestamp(archive_path.stat().st_mtime, tz=UTC)


def apply_gfs_retention(
    output_dir: Path,
    *,
    daily_keep: int = 7,
    weekly_keep: int = 4,
    monthly_keep: int = 6,
) -> list[Path]:
    """
    Apply Grandfather-Father-Son (daily / weekly / monthly) archive retention.

    Keeps the newest `daily_keep` backups, plus the newest backup from each of the
    last `weekly_keep` ISO weeks and `monthly_keep` calendar months, pruning all
    older archives along with their `.sha256` sidecars.
    """
    archives = sorted(
        output_dir.glob("familyvault-*.fvbkp"),
        key=_archive_timestamp,
        reverse=True,
    )
    if not archives:
        return []

    keep_set: set[Path] = set(archives[: max(daily_keep, 0)])

    seen_weeks: set[tuple[int, int]] = set()
    for path in archives:
        ts = _archive_timestamp(path)
        iso = ts.isocalendar()
        week_key = (iso.year, iso.week)
        if week_key not in seen_weeks:
            if len(seen_weeks) < max(weekly_keep, 0):
                keep_set.add(path)
                seen_weeks.add(week_key)

    seen_months: set[tuple[int, int]] = set()
    for path in archives:
        ts = _archive_timestamp(path)
        month_key = (ts.year, ts.month)
        if month_key not in seen_months:
            if len(seen_months) < max(monthly_keep, 0):
                keep_set.add(path)
                seen_months.add(month_key)

    pruned: list[Path] = []
    for archive in archives:
        if archive not in keep_set:
            archive.unlink(missing_ok=True)
            archive.with_suffix(".fvbkp.sha256").unlink(missing_ok=True)
            pruned.append(archive)
    return pruned


def reconcile_storage_and_database(db: Session, storage_root: Path) -> StorageHealthReport:
    """Compare Document database rows with disk ciphertext files to spot missing/corrupted blobs."""
    docs = list(db.scalars(select(Document)).all())
    referenced_keys: set[str] = set()
    missing: list[tuple[str, str]] = []
    corrupted: list[tuple[str, str]] = []
    healthy = 0

    resolved_root = storage_root.resolve()
    for doc in docs:
        key = doc.storage_object_key
        expected_sha = doc.ciphertext_sha256.lower()
        referenced_keys.add(key)
        blob_path = resolved_root / key[:2] / key
        if not blob_path.is_file():
            missing.append((key, expected_sha))
            continue
        if _sha256_file(blob_path) != expected_sha:
            corrupted.append((key, expected_sha))
            continue
        healthy += 1

    orphaned: list[str] = []
    if resolved_root.exists():
        for blob_path in sorted(resolved_root.rglob("*.bin")):
            if blob_path.is_file() and blob_path.name not in referenced_keys:
                orphaned.append(blob_path.name)

    return StorageHealthReport(
        total_documents=len(docs),
        healthy_blobs=healthy,
        missing_blobs=missing,
        corrupted_blobs=corrupted,
        orphaned_blobs=orphaned,
    )


def heal_storage_from_backup(
    *,
    db: Session,
    storage_root: Path,
    archive_path: Path,
    passphrase: str,
) -> StorageHealResult:
    """Restore missing or bit-rotted ciphertext blobs using a verified FVBKP01 backup archive."""
    report = reconcile_storage_and_database(db, storage_root)
    broken = report.missing_blobs + report.corrupted_blobs
    if not broken:
        return StorageHealResult(
            restored_keys=[],
            unrecoverable_keys=[],
            already_healthy=report.healthy_blobs,
        )

    restored: list[str] = []
    unrecoverable: list[str] = []
    resolved_root = storage_root.resolve()

    with tempfile.TemporaryDirectory(prefix="fv_heal_") as tmp:
        tmp_dir = Path(tmp)
        restore_encrypted_backup_bytes(
            encrypted_backup=archive_path.read_bytes(),
            passphrase=passphrase,
            destination_dir=tmp_dir,
        )
        extracted_storage = tmp_dir / "storage_data"
        for key, expected_sha in broken:
            candidate = extracted_storage / key[:2] / key
            if not candidate.is_file() or _sha256_file(candidate) != expected_sha.lower():
                unrecoverable.append(key)
                continue
            target = resolved_root / key[:2] / key
            _atomic_copy_file(candidate, target)
            restored.append(key)

    return StorageHealResult(
        restored_keys=restored,
        unrecoverable_keys=unrecoverable,
        already_healthy=report.healthy_blobs,
    )


def _verify_sidecar_if_present(archive_path: Path, data: bytes) -> None:
    sha_path = archive_path.with_suffix(".fvbkp.sha256")
    if sha_path.exists():
        expected_hex = sha_path.read_text(encoding="utf-8").strip().split()[0].lower()
        actual_hex = hashlib.sha256(data).hexdigest()
        if expected_hex != actual_hex:
            raise ValueError("Backup archive SHA-256 sidecar verification failed.")


def restore_full_system(
    *,
    archive_path: Path,
    passphrase: str,
    target_database_url: str,
    target_storage_dir: Path,
    verify_blobs: bool = True,
) -> FullRestoreResult:
    """
    Perform full disaster recovery of both database and encrypted object storage
    from an FVBKP01 archive, then reconcile restored database rows with disk blobs.
    """
    archive_bytes = archive_path.read_bytes()
    _verify_sidecar_if_present(archive_path, archive_bytes)

    with tempfile.TemporaryDirectory(prefix="fv_full_restore_") as tmp:
        tmp_dir = Path(tmp)
        extracted = restore_encrypted_backup_bytes(
            encrypted_backup=archive_bytes,
            passphrase=passphrase,
            destination_dir=tmp_dir,
        )
        manifest_report = verify_extracted_manifest(tmp_dir)
        if not manifest_report.is_valid:
            raise ValueError(
                "Backup manifest integrity check failed: "
                f"missing={manifest_report.missing_blobs}, "
                f"mismatched={manifest_report.mismatched_blobs}"
            )

        restored_blob_count = 0
        extracted_storage = tmp_dir / "storage_data"
        resolved_storage = target_storage_dir.resolve()
        resolved_storage.mkdir(parents=True, exist_ok=True)
        if extracted_storage.exists():
            for src_blob in sorted(extracted_storage.rglob("*.bin")):
                if src_blob.is_file():
                    rel = src_blob.relative_to(extracted_storage)
                    _atomic_copy_file(src_blob, resolved_storage / rel)
                    restored_blob_count += 1

        db_restored = False
        sqlite_dump = tmp_dir / "familyvault_sqlite.db"
        pg_dump_sql = tmp_dir / "postgres_dump.sql"
        if target_database_url.startswith("sqlite:///") and sqlite_dump.is_file():
            target_db_path = Path(target_database_url.removeprefix("sqlite:///")).resolve()
            _atomic_copy_file(sqlite_dump, target_db_path)
            db_restored = True
        elif target_database_url.startswith("postgresql") and pg_dump_sql.is_file():
            psql_bin = shutil.which("psql")
            if psql_bin is None:
                raise FileNotFoundError("psql binary not found on PATH for PostgreSQL restore.")
            libpq_url = target_database_url.replace("postgresql+psycopg://", "postgresql://", 1)
            subprocess.run(  # noqa: S603 - fixed binary path & explicit argument list
                [psql_bin, "-v", "ON_ERROR_STOP=1", f"--file={pg_dump_sql}", libpq_url],
                check=True,
            )
            db_restored = True

    storage_health: StorageHealthReport | None = None
    if verify_blobs and db_restored:
        engine = build_engine(target_database_url)
        try:
            with Session(engine) as session:
                storage_health = reconcile_storage_and_database(session, target_storage_dir)
                if not storage_health.is_healthy:
                    raise ValueError(
                        "Post-restore reconciliation found inconsistencies: "
                        f"missing={len(storage_health.missing_blobs)}, "
                        f"corrupted={len(storage_health.corrupted_blobs)}"
                    )
        finally:
            engine.dispose()

    return FullRestoreResult(
        entries_extracted=len(extracted),
        restored_blobs=restored_blob_count,
        database_restored=db_restored,
        storage_health=storage_health,
    )
