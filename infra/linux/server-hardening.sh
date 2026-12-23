#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# FamilyVault Ubuntu/Debian Home Server Hardening & Directory Setup
# ==============================================================================
# Usage:
#   sudo DATA_DIR=/srv/familyvault ./infra/linux/server-hardening.sh
# ==============================================================================

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

DATA_DIR="${DATA_DIR:-/srv/familyvault}"

echo "[1/4] Updating apt packages and installing security essentials..."
apt-get update
apt-get install -y --no-install-recommends \
  ufw \
  fail2ban \
  unattended-upgrades \
  wireguard \
  curl \
  openssl \
  ca-certificates

echo "[2/4] Enabling unattended security upgrades..."
dpkg-reconfigure -f noninteractive unattended-upgrades || true

echo "[3/4] Creating persistent data directories under ${DATA_DIR}..."
mkdir -p \
  "${DATA_DIR}/postgres" \
  "${DATA_DIR}/storage" \
  "${DATA_DIR}/backups" \
  "${DATA_DIR}/caddy_data" \
  "${DATA_DIR}/caddy_config"

chmod 700 "${DATA_DIR}/postgres" "${DATA_DIR}/storage" "${DATA_DIR}/backups"

echo "[4/4] Hardening SSH daemon drop-in config..."
mkdir -p /etc/ssh/sshd_config.d
cat <<'EOF' > /etc/ssh/sshd_config.d/99-familyvault-hardening.conf
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
X11Forwarding no
MaxAuthTries 3
EOF

if sshd -t; then
  systemctl reload ssh || systemctl reload sshd || true
fi

systemctl enable --now fail2ban

echo "Server hardening complete."
echo "Next: verify SSH key login works BEFORE closing your current session."
