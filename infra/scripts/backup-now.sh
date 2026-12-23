#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Trigger an Immediate Encrypted FVBKP01 Backup + Verification
# ==============================================================================
# Usage:
#   ./infra/scripts/backup-now.sh
# ==============================================================================

COMPOSE_CMD=(docker compose --env-file .env.production -f docker-compose.prod.yml)

echo "Running on-demand encrypted backup inside backup container..."
"${COMPOSE_CMD[@]}" exec -T backup sh -c '
  python -m app.cli backup create &&
  latest=$(ls -t /app/backups/familyvault-*.fvbkp | head -n1) &&
  python -m app.cli backup verify "$latest"
'
