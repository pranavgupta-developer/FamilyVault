#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Live Storage vs Database Integrity Audit (Detects Bit-Rot or Missing Blobs)
# ==============================================================================
# Usage:
#   ./infra/scripts/storage-check.sh
# ==============================================================================

COMPOSE_CMD=(docker compose --env-file .env.production -f docker-compose.prod.yml)

echo "Auditing encrypted blob files against database SHA-256 checksums..."
"${COMPOSE_CMD[@]}" exec -T backend python -m app.cli storage verify
