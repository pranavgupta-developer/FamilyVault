#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# FamilyVault Linux UFW Firewall Configuration
# ==============================================================================
# Usage:
#   sudo LAN_CIDR="192.168.1.0/24" WG_IFACE="wg0" ./infra/linux/ufw-setup.sh
#
# Security guarantees:
# - Default deny all incoming traffic.
# - PostgreSQL (5432), Backend (8000), and Frontend (3000) are NEVER opened.
# - HTTPS (443/tcp) is permitted ONLY inside the WireGuard VPN interface (wg0).
# - Only WireGuard UDP (51820/udp) needs router port-forwarding for remote access.
# ==============================================================================

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

LAN_CIDR="${LAN_CIDR:-192.168.1.0/24}"
WG_IFACE="${WG_IFACE:-wg0}"
WG_PORT="${WG_PORT:-51820}"
SSH_PORT="${SSH_PORT:-22}"

echo "Configuring UFW defaults..."
ufw default deny incoming
ufw default allow outgoing

# Allow SSH strictly from trusted home LAN and WireGuard VPN (never public internet)
ufw allow from "${LAN_CIDR}" to any port "${SSH_PORT}" proto tcp comment "SSH from home LAN"
ufw allow in on "${WG_IFACE}" to any port "${SSH_PORT}" proto tcp comment "SSH over WireGuard"

# Allow WireGuard VPN handshake endpoint (only port forwarded by your router)
ufw allow "${WG_PORT}/udp" comment "WireGuard VPN"

# Allow HTTPS/HTTP reverse proxy ONLY via WireGuard VPN interface
ufw allow in on "${WG_IFACE}" to any port 443 proto tcp comment "FamilyVault HTTPS via VPN"
ufw allow in on "${WG_IFACE}" to any port 80 proto tcp comment "FamilyVault HTTP->HTTPS redirect via VPN"

echo "Enabling UFW..."
ufw --force enable
ufw status verbose
