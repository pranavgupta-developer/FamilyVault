#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Independent Off-Site Encrypted Backup Sync (Zero-Knowledge Ciphertext Only)
# ==============================================================================
# Syncs ONLY Argon2id + AES-256-GCM encrypted `.fvbkp` archives and `.sha256`
# sidecars to an independent off-site target. Never copies `.env.production`,
# plaintext secrets, or unwrapped keys. Append-only (does NOT `--delete` remote
# files) so ransomware on the home server cannot erase older off-site snapshots.
#
# Supported modes (`OFFSITE_MODE`):
#   local_drive : Sync to a secondary external USB drive or mounted NAS
#   rsync_ssh   : Sync via SSH to a remote NAS / trusted family member host
#   rclone      : Sync encrypted `.fvbkp` blobs to cloud storage via rclone copy
#
# Usage example:
#   OFFSITE_MODE=local_drive OFFSITE_TARGET=/mnt/usb_backup/familyvault ./infra/scripts/offsite-sync.sh
#   OFFSITE_MODE=rclone OFFSITE_TARGET=b2-encrypted-remote:familyvault-backups ./infra/scripts/offsite-sync.sh
# ==============================================================================

DATA_DIR="${DATA_DIR:-/srv/familyvault}"
BACKUP_SRC="${DATA_DIR}/backups"
OFFSITE_MODE="${OFFSITE_MODE:-}"
OFFSITE_TARGET="${OFFSITE_TARGET:-}"

if [[ -z "${OFFSITE_MODE}" || -z "${OFFSITE_TARGET}" ]]; then
  echo "Set OFFSITE_MODE (local_drive|rsync_ssh|rclone) and OFFSITE_TARGET." >&2
  exit 1
fi

if [[ ! -d "${BACKUP_SRC}" ]]; then
  echo "Backup source directory does not exist: ${BACKUP_SRC}" >&2
  exit 1
fi

ARCHIVE_COUNT="$(find "${BACKUP_SRC}" -maxdepth 1 -name 'familyvault-*.fvbkp' | wc -l | tr -d ' ')"
if [[ "${ARCHIVE_COUNT}" -eq 0 ]]; then
  echo "No encrypted .fvbkp archives found in ${BACKUP_SRC}; aborting off-site sync." >&2
  exit 1
fi

case "${OFFSITE_MODE}" in
  local_drive)
    mkdir -p "${OFFSITE_TARGET}"
    rsync -av --ignore-existing \
      --include='familyvault-*.fvbkp' \
      --include='familyvault-*.fvbkp.sha256' \
      --exclude='*' \
      "${BACKUP_SRC}/" "${OFFSITE_TARGET}/"
    ;;
  rsync_ssh)
    rsync -avz --ignore-existing -e "ssh -o BatchMode=yes" \
      --include='familyvault-*.fvbkp' \
      --include='familyvault-*.fvbkp.sha256' \
      --exclude='*' \
      "${BACKUP_SRC}/" "${OFFSITE_TARGET}/"
    ;;
  rclone)
    rclone copy "${BACKUP_SRC}" "${OFFSITE_TARGET}" \
      --include 'familyvault-*.fvbkp' \
      --include 'familyvault-*.fvbkp.sha256' \
      --ignore-existing \
      --transfers 2
    ;;
  *)
    echo "Unsupported OFFSITE_MODE: ${OFFSITE_MODE}" >&2
    exit 1
    ;;
esac

echo "Off-site encrypted sync complete (${ARCHIVE_COUNT} local archive(s) evaluated, append-only)."
