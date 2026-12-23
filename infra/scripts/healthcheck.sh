#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# FamilyVault Home Server Health, Disk & Backup Age Monitor
# ==============================================================================
# Can be run via cron every 15 minutes or manually:
#   BASE_URL="https://vault.home.arpa" DATA_DIR="/srv/familyvault" ./infra/scripts/healthcheck.sh
# ==============================================================================

BASE_URL="${BASE_URL:-https://127.0.0.1}"
DATA_DIR="${DATA_DIR:-/srv/familyvault}"
MAX_DISK_PERCENT="${MAX_DISK_PERCENT:-85}"
MAX_BACKUP_AGE_HOURS="${MAX_BACKUP_AGE_HOURS:-36}"
CURL_FLAGS="${CURL_FLAGS:--kfsS}"

echo "[1/3] Checking FamilyVault readiness endpoint (${BASE_URL}/health/ready)..."
curl ${CURL_FLAGS} "${BASE_URL}/health/ready" >/dev/null
echo "  OK: backend + PostgreSQL ready"

echo "[2/3] Checking storage disk usage under ${DATA_DIR}..."
TARGET_PATH="${DATA_DIR}"
if [[ ! -d "${TARGET_PATH}" ]]; then
  TARGET_PATH="."
fi
DISK_PCT="$(df -P "${TARGET_PATH}" | awk 'NR==2 {gsub("%", "", $5); print $5}')"
echo "  Disk utilization: ${DISK_PCT}% (threshold: ${MAX_DISK_PERCENT}%)"
if [[ "${DISK_PCT}" -ge "${MAX_DISK_PERCENT}" ]]; then
  echo "  ALERT: Disk utilization exceeded ${MAX_DISK_PERCENT}%!" >&2
  exit 1
fi

echo "[3/3] Checking latest encrypted backup archive under ${DATA_DIR}/backups..."
if [[ -d "${DATA_DIR}/backups" ]]; then
  LATEST_BKP="$(ls -t "${DATA_DIR}/backups"/familyvault-*.fvbkp 2>/dev/null | head -n1 || true)"
  if [[ -z "${LATEST_BKP}" ]]; then
    echo "  WARNING: No .fvbkp archive found yet in ${DATA_DIR}/backups" >&2
    exit 1
  fi
  AGE_HOURS="$(python3 -c 'import os, time, sys; print(int((time.time() - os.path.getmtime(sys.argv[1])) // 3600))' "${LATEST_BKP}")"
  echo "  Latest backup: $(basename "${LATEST_BKP}") (${AGE_HOURS}h old)"
  if [[ "${AGE_HOURS}" -gt "${MAX_BACKUP_AGE_HOURS}" ]]; then
    echo "  ALERT: Latest backup is older than ${MAX_BACKUP_AGE_HOURS} hours!" >&2
    exit 1
  fi
else
  echo "  Skipped backup age check (${DATA_DIR}/backups does not exist on this host)."
fi

echo "All FamilyVault monitoring checks passed."
