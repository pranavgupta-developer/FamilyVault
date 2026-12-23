"""Operational CLI for encrypted FVBKP01 backups, verification, storage healing, and recovery."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from app.core.config import Settings, get_settings
from app.db.session import SessionLocal
from app.modules.storage.backup import (
    create_encrypted_backup_bytes,
    restore_encrypted_backup_bytes,
)
from app.modules.storage.recovery import (
    apply_gfs_retention,
    build_backup_manifest,
    heal_storage_from_backup,
    reconcile_storage_and_database,
    restore_full_system,
    verify_extracted_manifest,
)


def _dump_postgres_if_applicable(database_url: str, temp_dir: Path) -> Path | None:
    """Create a PostgreSQL SQL dump (pg_dump) or locate SQLite database file."""
    if database_url.startswith("sqlite:///"):
        sqlite_path = Path(database_url.removeprefix("sqlite:///")).resolve()
        if sqlite_path.exists():
            target = temp_dir / "familyvault_sqlite.db"
            shutil.copy2(sqlite_path, target)
            return target
        return None

    if database_url.startswith("postgresql"):
        pg_dump_bin = shutil.which("pg_dump")
        if pg_dump_bin is None:
            raise FileNotFoundError("pg_dump binary not found on PATH.")
        libpq_url = database_url.replace("postgresql+psycopg://", "postgresql://", 1)
        dump_path = temp_dir / "postgres_dump.sql"
        subprocess.run(  # noqa: S603 - fixed binary path & explicit argument list
            [
                pg_dump_bin,
                "--clean",
                "--if-exists",
                "--no-owner",
                "--no-privileges",
                f"--file={dump_path}",
                libpq_url,
            ],
            check=True,
        )
        return dump_path

    return None


def create_backup_archive(
    *,
    settings: Settings,
    output_dir: Path,
    passphrase: str,
    keep_count: int | None = None,
    daily_keep: int | None = None,
    weekly_keep: int | None = None,
    monthly_keep: int | None = None,
    include_db: bool = True,
) -> tuple[Path, Path, int]:
    """Create an encrypted FVBKP01 archive with manifest, SHA-256 sidecar, and GFS pruning."""
    output_dir.mkdir(parents=True, exist_ok=True)
    storage_dir = Path(settings.storage_local_path).resolve()
    db_type = "sqlite" if settings.database_url.startswith("sqlite") else "postgresql"

    with tempfile.TemporaryDirectory(prefix="fv_backup_") as tmp:
        tmp_dir = Path(tmp)
        source_paths: dict[str, Path] = {}
        if storage_dir.exists():
            source_paths["storage_data"] = storage_dir

        manifest = build_backup_manifest(storage_dir=storage_dir, database_type=db_type)
        manifest_path = tmp_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        source_paths["manifest.json"] = manifest_path

        if include_db:
            db_artifact = _dump_postgres_if_applicable(settings.database_url, tmp_dir)
            if db_artifact is not None:
                source_paths[db_artifact.name] = db_artifact

        encrypted_bytes = create_encrypted_backup_bytes(
            source_paths=source_paths,
            passphrase=passphrase,
        )

    timestamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%SZ")
    archive_path = output_dir / f"familyvault-{timestamp}.fvbkp"
    sha_path = output_dir / f"familyvault-{timestamp}.fvbkp.sha256"

    archive_path.write_bytes(encrypted_bytes)
    os.chmod(archive_path, 0o600)
    digest = hashlib.sha256(encrypted_bytes).hexdigest()
    sha_path.write_text(f"{digest}  {archive_path.name}\n", encoding="utf-8")
    os.chmod(sha_path, 0o600)

    if keep_count is not None:
        pruned_paths = apply_gfs_retention(
            output_dir, daily_keep=keep_count, weekly_keep=0, monthly_keep=0
        )
    else:
        pruned_paths = apply_gfs_retention(
            output_dir,
            daily_keep=daily_keep if daily_keep is not None else settings.backup_retention_daily,
            weekly_keep=(
                weekly_keep if weekly_keep is not None else settings.backup_retention_weekly
            ),
            monthly_keep=(
                monthly_keep if monthly_keep is not None else settings.backup_retention_monthly
            ),
        )
    return archive_path, sha_path, len(pruned_paths)


def verify_backup_archive(*, archive_path: Path, passphrase: str) -> list[str]:
    """Verify SHA-256 sidecar, decrypt FVBKP01 archive, and verify embedded blob manifest."""
    data = archive_path.read_bytes()
    sha_path = archive_path.with_suffix(".fvbkp.sha256")
    if sha_path.exists():
        expected_hex = sha_path.read_text(encoding="utf-8").strip().split()[0].lower()
        actual_hex = hashlib.sha256(data).hexdigest()
        if expected_hex != actual_hex:
            raise ValueError("Backup archive SHA-256 sidecar verification failed.")

    with tempfile.TemporaryDirectory(prefix="fv_verify_") as tmp:
        tmp_dir = Path(tmp)
        entries = restore_encrypted_backup_bytes(
            encrypted_backup=data,
            passphrase=passphrase,
            destination_dir=tmp_dir,
        )
        manifest_report = verify_extracted_manifest(tmp_dir)
        if not manifest_report.is_valid:
            raise ValueError(
                "Manifest verification failed: "
                f"missing={manifest_report.missing_blobs}, "
                f"mismatched={manifest_report.mismatched_blobs}"
            )
        return entries


def _resolve_passphrase(args_passphrase: str | None, settings: Settings) -> str:
    passphrase = args_passphrase or settings.backup_passphrase
    if not passphrase:
        raise ValueError(
            "Backup passphrase required via --passphrase, BACKUP_PASSPHRASE, "
            "or BACKUP_PASSPHRASE_FILE."
        )
    return passphrase


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for home-server backup, integrity check, and disaster recovery."""
    parser = argparse.ArgumentParser(description="FamilyVault reliability and recovery CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # --- backup subcommands ---
    backup_parser = subparsers.add_parser("backup", help="Manage encrypted backups")
    backup_sub = backup_parser.add_subparsers(dest="action", required=True)

    create_p = backup_sub.add_parser("create", help="Create an encrypted FVBKP01 archive")
    create_p.add_argument("--output-dir", default=None, help="Directory to store .fvbkp archives")
    create_p.add_argument("--passphrase", default=None, help="Backup encryption passphrase")
    create_p.add_argument(
        "--keep", type=int, default=None, help="Flat archive count (disables GFS)"
    )
    create_p.add_argument("--daily-keep", type=int, default=None, help="GFS daily archives to keep")
    create_p.add_argument("--weekly-keep", type=int, default=None, help="GFS weekly archives")
    create_p.add_argument("--monthly-keep", type=int, default=None, help="GFS monthly archives")
    create_p.add_argument("--skip-db", action="store_true", help="Archive storage_data only")

    verify_p = backup_sub.add_parser("verify", help="Verify checksum, decryption, and manifest")
    verify_p.add_argument("archive", help="Path to .fvbkp archive")
    verify_p.add_argument("--passphrase", default=None, help="Backup encryption passphrase")

    # --- restore subcommand ---
    restore_p = subparsers.add_parser("restore", help="Restore an encrypted archive safely")
    restore_p.add_argument("archive", help="Path to .fvbkp archive")
    restore_p.add_argument(
        "destination",
        nargs="?",
        default=None,
        help="Target extraction directory (omit when passing --full)",
    )
    restore_p.add_argument("--passphrase", default=None, help="Backup encryption passphrase")
    restore_p.add_argument(
        "--full",
        action="store_true",
        help="Restore both database and storage into configured/target locations",
    )
    restore_p.add_argument("--database-url", default=None, help="Override target database URL")
    restore_p.add_argument("--storage-dir", default=None, help="Override target storage directory")

    # --- storage subcommands ---
    storage_parser = subparsers.add_parser("storage", help="Check or heal ciphertext storage")
    storage_sub = storage_parser.add_subparsers(dest="action", required=True)

    storage_sub.add_parser("verify", help="Reconcile Document rows against disk .bin blobs")

    heal_p = storage_sub.add_parser(
        "heal", help="Restore missing or corrupted .bin blobs from an encrypted backup"
    )
    heal_p.add_argument("archive", help="Path to verified .fvbkp archive")
    heal_p.add_argument("--passphrase", default=None, help="Backup encryption passphrase")

    args = parser.parse_args(argv)
    settings = get_settings()

    try:
        if args.command == "storage" and args.action == "verify":
            db = SessionLocal()
            try:
                report = reconcile_storage_and_database(db, Path(settings.storage_local_path))
            finally:
                db.close()
            print(
                f"Storage verify: total={report.total_documents}, healthy={report.healthy_blobs}, "
                f"missing={len(report.missing_blobs)}, corrupted={len(report.corrupted_blobs)}, "
                f"orphaned={len(report.orphaned_blobs)}"
            )
            return 0 if report.is_healthy else 2

        passphrase = _resolve_passphrase(getattr(args, "passphrase", None), settings)

        if args.command == "storage" and args.action == "heal":
            db = SessionLocal()
            try:
                heal_res = heal_storage_from_backup(
                    db=db,
                    storage_root=Path(settings.storage_local_path),
                    archive_path=Path(args.archive).resolve(),
                    passphrase=passphrase,
                )
            finally:
                db.close()
            print(
                f"Storage heal: restored={len(heal_res.restored_keys)}, "
                f"unrecoverable={len(heal_res.unrecoverable_keys)}, "
                f"already_healthy={heal_res.already_healthy}"
            )
            return 0 if not heal_res.unrecoverable_keys else 2

        if args.command == "backup" and args.action == "create":
            out_dir = Path(args.output_dir or settings.backup_output_dir).resolve()
            archive_path, sha_path, pruned = create_backup_archive(
                settings=settings,
                output_dir=out_dir,
                passphrase=passphrase,
                keep_count=args.keep,
                daily_keep=args.daily_keep,
                weekly_keep=args.weekly_keep,
                monthly_keep=args.monthly_keep,
                include_db=not args.skip_db,
            )
            print(
                f"Created encrypted backup: {archive_path} "
                f"(checksum={sha_path.name}, pruned={pruned})"
            )
            return 0

        if args.command == "backup" and args.action == "verify":
            entries = verify_backup_archive(
                archive_path=Path(args.archive).resolve(),
                passphrase=passphrase,
            )
            print(f"Verified encrypted backup successfully ({len(entries)} entries).")
            return 0

        if args.command == "restore":
            archive = Path(args.archive).resolve()
            if args.full:
                result = restore_full_system(
                    archive_path=archive,
                    passphrase=passphrase,
                    target_database_url=args.database_url or settings.database_url,
                    target_storage_dir=Path(args.storage_dir or settings.storage_local_path),
                )
                print(
                    f"Full restore completed: blobs={result.restored_blobs}, "
                    f"db_restored={result.database_restored}"
                )
                return 0
            if not args.destination:
                raise ValueError("Specify extraction destination or pass --full.")
            entries = restore_encrypted_backup_bytes(
                encrypted_backup=archive.read_bytes(),
                passphrase=passphrase,
                destination_dir=Path(args.destination).resolve(),
            )
            print(f"Restored {len(entries)} entries into {Path(args.destination).resolve()}.")
            return 0
    except Exception as exc:  # noqa: BLE001
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
