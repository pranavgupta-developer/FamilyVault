#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Non-Destructive Disaster Recovery Verification Drill
# ==============================================================================
# Extracts and verifies a chosen .fvbkp archive into a temporary directory
# inside the container so you can prove recovery works without overwriting
# the live PostgreSQL database or storage directory.
#
# Usage:
#   ./infra/scripts/restore-drill.sh /app/backups/familyvault-YYYYMMDD-HHMMSSZ.fvbkp
# ==============================================================================

ARCHIVE_IN_CONTAINER="${1:-}"
if [[ -z "${ARCHIVE_IN_CONTAINER}" ]]; then
  echo "Usage: $0 /app/backups/familyvault-<timestamp>.fvbkp" >&2
  exit 1
fi

COMPOSE_CMD=(docker compose --env-file .env.production -f docker-compose.prod.yml)

echo "Running non-destructive restore drill for ${ARCHIVE_IN_CONTAINER}..."
"${COMPOSE_CMD[@]}" exec -T backup sh -c '
  tmp_dir=$(mktemp -d /tmp/fv_restore_drill_XXXXXX)
  trap "rm -rf \"$tmp_dir\"" EXIT
  python -m app.cli restore "'"${ARCHIVE_IN_CONTAINER}"'" "$tmp_dir"
  ls -la "$tmp_dir"
'
echo "Restore drill completed cleanly (live data untouched)."
