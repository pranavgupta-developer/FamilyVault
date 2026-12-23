# FamilyVault Home Server Deployment & Hardware Guide

This guide explains how to deploy **FamilyVault** safely on a private Linux home server using **Docker Compose**, **Caddy** (HTTPS reverse proxy), **WireGuard VPN**, **UFW firewall**, **automated encrypted backups**, and **UPS/power-failure protection**.

> **Core Security Rule:** FamilyVault is designed so **neither PostgreSQL, SSH, the FastAPI backend, nor encrypted document blobs are ever exposed to the public internet.** Family members reach the web interface remotely only through an encrypted **WireGuard VPN tunnel**.

---

## 1. Home Server Hardware & Infrastructure Planning

You do not need expensive enterprise hardware for a 5–10 person family locker. A quiet mini-PC (Intel N100 / i3 / Ryzen 5) or small SFF tower consumes ~10–25W and handles encrypted binary uploads easily because **encryption happens in the user's browser**, not on the server CPU.

### Recommended Hardware Specifications

| Component | Minimum (Usable) | Recommended (5–10 Family Members) | Why |
| --- | --- | --- | --- |
| **CPU** | 2 cores (x86_64 or ARM64) | 4 cores (e.g., Intel N100 / Ryzen / Raspberry Pi 5 8GB) | Handles PostgreSQL, Caddy TLS, Argon2id backups, and concurrent downloads smoothly |
| **RAM** | 4 GB | **8 GB – 16 GB** | PostgreSQL + Docker + OS page cache + Argon2id backup worker (`64 MiB` per backup job) |
| **OS Boot Drive** | 64 GB SSD | **256 GB NVMe / SATA SSD** | Fast container image pulls, logs, PostgreSQL WAL; avoid SD cards (wear out fast) |
| **Document Storage** | 250 GB | **1 TB+ SSD or Mirrored HDDs** | Encrypted family PDFs/scans + local daily `.fvbkp` snapshots |
| **Network** | 100 Mbps Ethernet | **1 Gbps Wired Ethernet** | Never run a storage server over Wi-Fi; wired Ethernet avoids dropped uploads and latency spikes |

### SSD vs HDD & RAID Limitations

- **SSD vs HDD:**
  - **NVMe/SATA SSDs** are strongly recommended for PostgreSQL (`/srv/familyvault/postgres`) because databases perform many random reads/writes.
  - **HDDs** offer lower cost per TB for storing large `.fvbkp` backup archives or high-volume encrypted blobs.
  - **Wear leveling:** Monitor SSD SMART health monthly (`sudo smartctl -a /dev/nvme0n1`). Consumer SSDs are reliable for home workloads when kept below ~80% capacity.
- **RAID Limitations ("RAID is NOT a Backup"):**
  - Mirroring two drives (RAID-1 / ZFS mirror) protects against **one physical drive dying**, keeping the server online.
  - RAID **does NOT protect** against accidental deletion, software bugs, database corruption, ransomware, fire, or theft — anything deleted or encrypted by ransomware happens on **both** mirrored drives instantaneously.
  - Always combine your server storage with **versioned, off-site encrypted backups** (`FVBKP01` archives) following the **3-2-1 rule** (3 copies, 2 different media, 1 off-site).

### UPS & Power-Failure Recovery

- **Why a UPS (Uninterruptible Power Supply) matters:** Sudden power cuts during disk writes can corrupt the PostgreSQL write-ahead log (WAL) or leave filesystem journals dirty.
- **Recommended UPS:** A line-interactive UPS (500VA–750VA, e.g., APC/CyberPower with a USB data cable) gives a ~15–25W mini-PC 20–45 minutes of runtime.
- **Automatic Graceful Shutdown:** Install **NUT (Network UPS Tools)** or `apcupsd` on Linux so the server runs `systemctl poweroff` automatically when battery drops to 20%, cleanly stopping Docker (`postgres` flushes checkpoints safely).
- **BIOS Auto-Power-On:** Set BIOS `Restore on AC Power Loss = Power On` so the server boots itself when electricity returns, and `restart: unless-stopped` in [docker-compose.prod.yml](docker-compose.prod.yml) restarts all containers automatically.
- **Network Requirements:** Assign a **DHCP static lease** (e.g., `192.168.1.50`) on your home router, set up **Dynamic DNS (DDNS)** if your ISP rotates your home IPv4 address, and forward **only UDP port `51820`** (WireGuard) to the home server.

---

## 2. Production Architecture & Network Isolation

```text
Authorized Family Device (Phone / Laptop)
   │  (WireGuard encrypted tunnel: UDP 51820)
   ▼
Home Router ──[Forwards ONLY UDP 51820]──▶ Home Server Firewall (UFW)
                                               │
                                               ▼ (Interface wg0 ONLY: TCP 443)
                                      ┌─────────────────┐
                                      │ Caddy Proxy     │  (TLS 1.2+/1.3 + HSTS)
                                      │ VPN_BIND_IP:443 │
                                      └────────┬────────┘
                      familyvault_edge_net     │
                         ┌─────────────────────┴─────────────────────┐
                         ▼                                           ▼
                ┌─────────────────┐                         ┌─────────────────┐
                │ Frontend (Nginx)│                         │ FastAPI Backend │
                └─────────────────┘                         └────────┬────────┘
                                                                     │
           ══════════════════════ familyvault_backend_net (internal: true) ══════════════════════
                         ┌───────────────────┬───────────────────────┴──────────────┐
                         ▼                   ▼                                      ▼
                ┌─────────────────┐ ┌─────────────────┐                    ┌─────────────────┐
                │ PostgreSQL 16   │ │ Background      │                    │ Encrypted Backup│
                │ (No host ports) │ │ Worker (Alerts) │                    │ Service (FVBKP01│
                └─────────────────┘ └─────────────────┘                    └─────────────────┘
```

### Why WireGuard VPN Instead of Exposing Port 443 to the Public Internet?

Exposing a home web server directly on public port `443`:
- Reveals your residential IP address to automated botnets scanning the entire IPv4 space 24/7.
- Means any future zero-day vulnerability in FastAPI, Nginx, or Caddy is immediately reachable by anonymous attackers worldwide.
- Puts your home LAN router port-forwarding one misconfiguration away from probing internal services.

With **WireGuard VPN**:
- Unauthenticated devices on the internet cannot even complete a TCP handshake with Caddy (`VPN_BIND_IP=10.8.0.1` + UFW `allow in on wg0`).
- Only devices possessing a valid cryptographic WireGuard private key + allowed peer IP can reach `https://vault.home.arpa`.
- Split-tunneling (`AllowedIPs = 10.8.0.1/32`) sends **only** FamilyVault traffic through your home connection while keeping regular browsing fast on the user's own connection.

---

## 3. Step-by-Step Linux Home Server Setup

### Step 1: Prepare Ubuntu Server / Debian Linux

Run the automated server-hardening script from the repository root:

```bash
chmod +x infra/linux/*.sh infra/scripts/*.sh
sudo DATA_DIR=/srv/familyvault ./infra/linux/server-hardening.sh
```

This installs `ufw`, `fail2ban`, `unattended-upgrades`, and `wireguard`, disables SSH password logins (`PasswordAuthentication no`, root login disabled), and creates `/srv/familyvault/{postgres,storage,backups,caddy_data,caddy_config}` with `0700` permissions.

> **Warning:** Confirm SSH public-key login works in a second terminal before closing your active SSH session.

### Step 2: Configure WireGuard VPN (`wg0`)

On your home server:

```bash
sudo mkdir -p /etc/wireguard
wg genkey | sudo tee /etc/wireguard/server_private.key | wg pubkey | sudo tee /etc/wireguard/server_public.key
sudo chmod 600 /etc/wireguard/server_private.key
```

Copy [infra/wireguard/wg0.conf.example](infra/wireguard/wg0.conf.example) to `/etc/wireguard/wg0.conf`, insert the server private key and each family member device's WireGuard public key, then start WireGuard:

```bash
sudo chmod 600 /etc/wireguard/wg0.conf
sudo systemctl enable --now wg-quick@wg0
sudo wg show
```

### Step 3: Enable the Host Firewall (`UFW`)

Adjust `LAN_CIDR` to match your home router subnet (for example `192.168.1.0/24`):

```bash
sudo LAN_CIDR="192.168.1.0/24" WG_IFACE="wg0" ./infra/linux/ufw-setup.sh
```

Check `sudo ufw status verbose` to verify **only**:
- `51820/udp` is open globally for WireGuard handshakes
- `443/tcp` and `80/tcp` are allowed strictly `on wg0`
- `22/tcp` (SSH) is allowed strictly from `LAN_CIDR` and `wg0`
- `5432` (PostgreSQL), `8000` (FastAPI), and `3000` are **not** open anywhere.

### Step 4: Generate Production Secrets

Generate strong cryptographic secrets into `.env.production` (`chmod 600`, never printed to stdout or committed to Git):

```bash
./infra/scripts/generate-secrets.sh
```

Then edit `.env.production` to set:
1. `VPN_BIND_IP=10.8.0.1` (your WireGuard `wg0` server IP; keep `127.0.0.1` only if testing locally on the host first).
2. `FAMILYVAULT_DOMAIN=vault.home.arpa` (or your internal hostname).
3. `CORS_ORIGINS=https://vault.home.arpa` and `TRUSTED_HOSTS=vault.home.arpa,localhost,127.0.0.1,backend`.
4. `ALLOW_SELF_REGISTRATION=false` after registering the first Family Administrator account (all subsequent family members register via admin-issued invitation tokens).

> **Important:** Write down `BACKUP_PASSPHRASE` from `.env.production` in a secure offline password manager or printed recovery sheet stored separately from the server! Encrypted backups (`FVBKP01`) cannot be decrypted without it.

### Step 5: Start the Production Stack

```bash
docker compose --env-file .env.production -f docker-compose.prod.yml up -d --build
```

Inspect container status and logs:

```bash
docker compose --env-file .env.production -f docker-compose.prod.yml ps
docker compose --env-file .env.production -f docker-compose.prod.yml logs -f backend caddy worker
```

### Step 6: Trust Caddy's Local Root CA on Family Devices

Because `vault.home.arpa` uses Caddy's built-in private CA (`tls internal`) so it needs zero public DNS/cloud exposure, export Caddy's public root certificate once and install it on authorized family devices:

```bash
docker cp familyvault-caddy-prod:/data/caddy/pki/authorities/local/root.crt ./familyvault-local-ca.crt
```

Add `10.8.0.1 vault.home.arpa` to each device's hosts file (or configure local DNS on the WireGuard gateway) and trust `familyvault-local-ca.crt` in your OS/browser certificate store so HTTPS shows a clean lock icon with zero warnings.

---

## 4. Alternative Option 3: Cloudflare Tunnel (Zero Open Ports, Any Browser Anywhere)

If family members need access from any browser without installing WireGuard (or if your home ISP uses CGNAT), use the built-in `tunnel` profile in [docker-compose.prod.yml](docker-compose.prod.yml) with [infra/caddy/Caddyfile.tunnel](infra/caddy/Caddyfile.tunnel).

### How Traffic Flows Safely

```text
Family Browser ──HTTPS──▶ Cloudflare Edge (+ Optional Cloudflare Access OTP)
                              │
                              ▼ (Outbound encrypted Argo Tunnel — 0 open router ports)
                     cloudflared container (familyvault_edge_net)
                              │
                              ▼
                     Caddy (:80 internal HTTP, blocks /health/metrics)
                              ├──▶ Frontend (Nginx)
                              └──▶ FastAPI Backend ──▶ PostgreSQL (internal: true)
```

### Step-by-Step Setup

1. **Create a Cloudflare Tunnel:**
   - In the Cloudflare Zero Trust Dashboard, go to **Networks → Tunnels → Create a tunnel → Cloudflared**.
   - Under **Public Hostname**, map `vault.yourdomain.com` to Service **HTTP** URL **`caddy:80`** (never expose PostgreSQL `5432` or FastAPI `8000`).
   - Copy the generated tunnel token (`CLOUDFLARE_TUNNEL_TOKEN`).
2. **Update `.env.production`:**
   ```dotenv
   VPN_BIND_IP=127.0.0.1
   FAMILYVAULT_DOMAIN=vault.yourdomain.com
   CADDYFILE_PATH=./infra/caddy/Caddyfile.tunnel
   CORS_ORIGINS=https://vault.yourdomain.com
   TRUSTED_HOSTS=vault.yourdomain.com,caddy,localhost,127.0.0.1,backend
   ALLOW_SELF_REGISTRATION=false
   CLOUDFLARE_TUNNEL_TOKEN=<your-cloudflare-tunnel-token>
   ```
   *(Keep `ALLOW_SELF_REGISTRATION=true` temporarily ONLY while creating the very first Family Administrator account, then set `false` and restart `backend` so new members must use invite tokens.)*
3. **Keep Home Router & Firewall Closed:**
   - You do **not** need to forward ports `80`, `443`, `51820`, or `5432` on your router (`ufw default deny incoming` stays completely closed to the public internet!).
4. **Start Stack with Tunnel Profile:**
   ```bash
   docker compose --env-file .env.production -f docker-compose.prod.yml --profile tunnel up -d --build
   ```
5. **Enforce Extra Login Hardening (Recommended for Public Hostnames):**
   - Enable **TOTP MFA** for every family account (`Settings & Security → Enable TOTP MFA`).
   - Optionally attach a **Cloudflare Access** Zero Trust email OTP policy in front of `vault.yourdomain.com` so strangers cannot even load the login form.

---

## 5. Testing External Network Isolation & Remote Access

Before storing real family documents, verify from an **external network** (for example, a smartphone on 5G/cellular data with Wi-Fi off):

1. **Without WireGuard enabled (Must FAIL):**
   - Attempt to open `https://<your-home-public-ip>` or `http://<your-home-public-ip>:8000` or `:5432` from cellular data.
   - Expected result: Connection **times out** (dropped silently by your router/UFW). Unauthorized public users cannot reach Caddy, FastAPI, Frontend, or PostgreSQL.
2. **With WireGuard enabled on the phone (Must SUCCEED):**
   - Toggle the WireGuard profile ON in the WireGuard mobile app.
   - Verify `https://vault.home.arpa/health/ready` returns `{"status":"ready","database":"connected"}`.
   - Log in to the FamilyVault web UI, enroll TOTP MFA, and verify encrypted document upload/decryption works over cellular data.

---

## 6. Monitoring, Maintenance & Backups

### Built-In Health & Metrics Endpoints

- **Liveness:** `GET /health`
- **Database Readiness:** `GET /health/ready` (`503` if PostgreSQL disconnects)
- **Operational Metrics (No PII):** `GET /health/metrics` (reports uptime seconds, database connectivity, encrypted blob count, total ciphertext bytes, active session count)

### Automated Host Monitoring Cron

Schedule [infra/scripts/healthcheck.sh](infra/scripts/healthcheck.sh) via `crontab -e` every 15 minutes to alert if readiness fails, disk usage exceeds 85%, or backups fall behind 36 hours:

```cron
*/15 * * * * BASE_URL="https://10.8.0.1" DATA_DIR="/srv/familyvault" /opt/FamilyVault/infra/scripts/healthcheck.sh >> /var/log/familyvault-health.log 2>&1
```

You can also connect Prometheus using [infra/monitoring/prometheus.yml.example](infra/monitoring/prometheus.yml.example) bound strictly to `127.0.0.1` or `10.8.0.1`.

### Background Worker & Automated `FVBKP01` Backups

- The **`worker`** container (`python -m app.worker`) runs hourly (`WORKER_INTERVAL_SECONDS=3600`) to generate expiration renewal notifications and prune expired sessions & MFA challenges.
- The **`backup`** container runs daily (`BACKUP_INTERVAL_SECONDS=86400`) via `python -m app.cli backup create`, combining a PostgreSQL `pg_dump` snapshot and encrypted `storage_data/*.bin` blobs into an **Argon2id + AES-256-GCM (`FVBKP01`)** archive + `.sha256` sidecar under `/srv/familyvault/backups`, verifies decryptability immediately (`python -m app.cli backup verify`), and retains the newest `BACKUP_RETENTION_COUNT` archives.
- **Off-site copy:** Because `.fvbkp` archives are already strongly encrypted with `BACKUP_PASSPHRASE` (and inner document files remain E2EE), you can safely sync `/srv/familyvault/backups/*.fvbkp` and `.sha256` to a USB drive or off-site storage (`rclone copy` / `rsync`) without exposing plaintext documents or keys.

Run a manual backup anytime:

```bash
./infra/scripts/backup-now.sh
```

Run a non-destructive recovery drill anytime:

```bash
./infra/scripts/restore-drill.sh /srv/familyvault/backups/familyvault-YYYYMMDD-HHMMSSZ.fvbkp
```

---

## 7. Disaster Recovery Procedure (When the Home Server Is Unavailable)

If the home server experiences hardware failure, disk loss, or OS corruption:

1. **Provision a replacement Linux machine** (or repair the drive) and install Docker + Git + WireGuard following Section 3.
2. **Copy your latest `.fvbkp` archive and `.sha256` sidecar** from your off-site backup drive onto the new server, and restore your `.env.production` (or regenerate secrets while keeping your `BACKUP_PASSPHRASE` to decrypt the backup).
3. **Decrypt and inspect the backup archive** into a temporary recovery directory:
   ```bash
   docker compose --env-file .env.production -f docker-compose.prod.yml run --rm --no-deps \
     -v /path/to/offsite_backups:/recovery:ro \
     -v /srv/familyvault/extracted:/extracted \
     backend python -m app.cli restore /recovery/familyvault-YYYYMMDD-HHMMSSZ.fvbkp /extracted
   ```
4. **Restore encrypted blobs** into `/srv/familyvault/storage`:
   ```bash
   rsync -a /srv/familyvault/extracted/storage_data/ /srv/familyvault/storage/
   ```
5. **Start PostgreSQL only** and import `postgres_dump.sql`:
   ```bash
   docker compose --env-file .env.production -f docker-compose.prod.yml up -d postgres
   cat /srv/familyvault/extracted/postgres_dump.sql | \
     docker compose --env-file .env.production -f docker-compose.prod.yml exec -T postgres \
       psql -U familyvault_user -d familyvault
   ```
6. **Start the full stack** (`docker compose --env-file .env.production -f docker-compose.prod.yml up -d`) and verify `/health/ready`, user login, and client-side document decryption with your family's vault passphrases / recovery codes.

> **Important E2EE Reminder:** Restoring PostgreSQL + encrypted storage restores all wrapped keys and encrypted documents, **but users still need their account Vault Passphrase or 24-character Recovery Code** in the browser to unwrap their private keys. Server backups never contain plaintext documents or unwrapped decryption keys.
