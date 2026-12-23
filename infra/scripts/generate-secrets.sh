#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Generate Production Secrets into .env.production (Never Prints Secrets)
# ==============================================================================
# Usage:
#   ./infra/scripts/generate-secrets.sh [.env.production]
# ==============================================================================

OUT_FILE="${1:-.env.production}"
TEMPLATE_FILE=".env.production.example"

if [[ ! -f "${TEMPLATE_FILE}" ]]; then
  echo "Missing ${TEMPLATE_FILE}. Run from repository root." >&2
  exit 1
fi

if [[ -f "${OUT_FILE}" ]]; then
  echo "${OUT_FILE} already exists. Refusing to overwrite existing secrets." >&2
  exit 1
fi

umask 077

# Hex tokens avoid special URI characters inside DATABASE_URL.
PG_PASS="$(openssl rand -hex 24)"
APP_SECRET="$(openssl rand -base64 36 | tr -d '\n')"
BKP_PASS="$(openssl rand -base64 24 | tr -d '\n')"

python3 - "${TEMPLATE_FILE}" "${OUT_FILE}" "${PG_PASS}" "${APP_SECRET}" "${BKP_PASS}" <<'PYEOF'
import pathlib
import sys

template_path = pathlib.Path(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])
pg_pass, app_secret, bkp_pass = sys.argv[3:6]

content = template_path.read_text(encoding="utf-8")
content = content.replace("REPLACE_WITH_GENERATE_SECRETS_SCRIPT", pg_pass)
content = content.replace("REPLACE_WITH_AT_LEAST_32_CHARS_RANDOM_SECRET", app_secret)
content = content.replace("REPLACE_WITH_STRONG_OFFSITE_BACKUP_PASSPHRASE", bkp_pass)
out_path.write_text(content, encoding="utf-8")
PYEOF

chmod 600 "${OUT_FILE}"
echo "Generated ${OUT_FILE} with chmod 600."
echo "IMPORTANT: Store a copy of BACKUP_PASSPHRASE from ${OUT_FILE} offline (password manager / paper)."
