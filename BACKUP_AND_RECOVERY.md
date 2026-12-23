# FamilyVault Backup, Reliability & Disaster Recovery Guide

This document defines how FamilyVault protects against disk failures, database corruption, accidental deletion, hardware loss, and ransomware while preserving **strict end-to-end encryption (E2EE)**.

---

## 1. The 3-2-1 Backup Rule (and Zero-Knowledge Guarantee)

FamilyVault implements the **3-2-1 backup strategy**:
- **3 copies** of your vault: live server data (`/srv/familyvault`), local backup snapshots (`/srv/familyvault/backups`), and an independent off-site copy.
- **2 different media types:** e.g., server NVMe/SSD + external USB HDD or remote storage.
- **1 off-site copy:** kept at a different physical location (e.g., encrypted cloud bucket, trusted family member's NAS, or swapped external drive).

### Why Off-Site Backups Reveal Zero Plaintext

Even if an off-site storage provider or USB drive is stolen, attackers face **two independent encryption layers**:
1. **Archive Layer (`FVBKP01`):** Created on the home server with **Argon2id** (`64 MiB`, `3` iterations) + **AES-256-GCM** using `BACKUP_PASSPHRASE` (separate from user passwords and `SERVER_SECRET_KEY`).
2. **Document Layer (`FVENC01`):** Every file inside `storage_data/*.bin` is *already* end-to-end encrypted by each family member's browser. Even after decrypting the outer `.fvbkp` archive, the off-site copy still contains only ciphertext blobs and wrapped DEKs.

> **Never sync `.env.production` alongside `.fvbkp` archives.** Keep `BACKUP_PASSPHRASE` on paper or in a separate password manager so a compromise of the off-site drive never reveals the decryption passphrase.

---

## 2. What Gets Backed Up (`FVBKP01` + `manifest.json`)

Running `python -m app.cli backup create` produces two files with `0600` permissions:
- `familyvault-YYYYMMDD-HHMMSSZ.fvbkp` — encrypted gzipped tar containing:
  - `postgres_dump.sql` (clean `pg_dump --clean --if-exists` snapshot) or `familyvault_sqlite.db`
  - `storage_data/<shard>/<32-hex>.bin` (all encrypted document blobs)
  - `manifest.json` — zero-PII manifest storing `{blob_count, total_blob_bytes, blobs: {object_key: {sha256, size_bytes}}}` (never filenames, document titles, or user emails)
- `familyvault-YYYYMMDD-HHMMSSZ.fvbkp.sha256` — outer ciphertext SHA-256 checksum for fast corruption detection before decryption.

---

## 3. GFS Retention Policy (Grandfather-Father-Son)

Simple "keep last 7 backups" policies fail if silent disk corruption or dormant ransomware goes unnoticed for 10 days. FamilyVault defaults to **GFS retention** ([recovery.py](backend/app/modules/storage/recovery.py)):

| Tier | Default | Setting | Purpose |
| --- | --- | --- | --- |
| **Daily (Son)** | `7` | `BACKUP_RETENTION_DAILY` | Fine-grained recovery from mistakes this week |
| **Weekly (Father)** | `4` | `BACKUP_RETENTION_WEEKLY` | One snapshot per ISO week (~1 month history) |
| **Monthly (Grandfather)** | `6` | `BACKUP_RETENTION_MONTHLY` | One snapshot per month (~6 months history) |

Older archives outside all three tiers (plus their `.sha256` sidecars) are pruned automatically after each successful backup.

---

## 4. Independent Off-Site Backup Sync

Use [infra/scripts/offsite-sync.sh](infra/scripts/offsite-sync.sh) to copy **only** `familyvault-*.fvbkp` and `.sha256` files to an independent location:

```bash
# Option A: External USB HDD / NAS mount
OFFSITE_MODE=local_drive OFFSITE_TARGET=/mnt/usb_backup/familyvault ./infra/scripts/offsite-sync.sh

# Option B: Remote family member Linux host / NAS over SSH
OFFSITE_MODE=rsync_ssh OFFSITE_TARGET=backupuser@remote-nas:/srv/familyvault-offsite ./infra/scripts/offsite-sync.sh

# Option C: Cloud object storage (Backblaze B2 / S3 / Google Drive) via rclone
OFFSITE_MODE=rclone OFFSITE_TARGET=b2-remote:familyvault-fvbkp ./infra/scripts/offsite-sync.sh
```

> **Append-Only Anti-Ransomware Design:** `offsite-sync.sh` intentionally omits `--delete` and uses `--ignore-existing` / `rclone copy`. If malware encrypts files on the home server, it **cannot** push deletions over old clean backups on your remote bucket (especially when paired with cloud bucket Object Lock / Immutable Versioning or an unmounted cold USB drive).

---

## 5. Integrity Verification & Storage Failure Detection

### Automated Backup Verification
Immediately after creating every daily archive, the `backup` container runs:

```bash
python -m app.cli backup verify /app/backups/familyvault-YYYYMMDD-HHMMSSZ.fvbkp
```

This checks three layers:
1. Outer `.fvbkp.sha256` checksum match
2. AES-256-GCM authentication tag + Argon2id passphrase decryption
3. Every archived `.bin` blob matches its `sha256` inside `manifest.json`

### Live Storage vs. Database Reconciliation
Check whether any live encrypted file on disk was lost, overwritten, or suffered bit-rot ([infra/scripts/storage-check.sh](infra/scripts/storage-check.sh)):

```bash
./infra/scripts/storage-check.sh
# Equivalent CLI inside backend container:
# python -m app.cli storage verify
```

`storage verify` compares every `Document` row (`storage_object_key`, `ciphertext_sha256`) in PostgreSQL against files on disk, reporting `healthy`, `missing`, `corrupted`, and `orphaned` blob counts.

---

## 6. Recovery Procedures

### Scenario A — Storage Failure / Missing or Corrupted Blobs (`storage heal`)

If PostgreSQL is intact but one or more `.bin` files in `/srv/familyvault/storage` were lost or corrupted on disk:

```bash
docker compose --env-file .env.production -f docker-compose.prod.yml exec -T backend \
  python -m app.cli storage heal /app/backups/familyvault-YYYYMMDD-HHMMSSZ.fvbkp
```

This decrypts the clean backup into a scratch directory, verifies each missing/corrupted blob matches the database's `ciphertext_sha256`, and atomically writes (`fsync` + `os.replace`) only the broken files back into `storage_data`.

### Scenario B — Full Database + Storage Restoration (`restore --full`)

To perform a complete restore from a verified `.fvbkp` archive onto a clean or replacement server:

```bash
docker compose --env-file .env.production -f docker-compose.prod.yml stop backend worker frontend
docker compose --env-file .env.production -f docker-compose.prod.yml up -d postgres

docker compose --env-file .env.production -f docker-compose.prod.yml run --rm --no-deps \
  -v /path/to/backups:/recovery:ro \
  backend python -m app.cli restore --full /recovery/familyvault-YYYYMMDD-HHMMSSZ.fvbkp

docker compose --env-file .env.production -f docker-compose.prod.yml up -d
```

`restore --full` automatically checks the `.sha256` sidecar, verifies `manifest.json`, atomically restores all encrypted blobs, imports `postgres_dump.sql` via `psql -v ON_ERROR_STOP=1`, and runs `reconcile_storage_and_database` to prove 100% consistency afterward.

### Scenario C — Ransomware Recovery Playbook

If ransomware infects the home server or encrypts host files:

1. **Contain immediately:** Power off or disconnect the infected host from LAN and unplug any connected backup USB drive so malware cannot spread. **Do NOT pay ransom.**
2. **Treat the OS as compromised:** Do not clean an infected Linux OS in place; reinstall Ubuntu/Debian cleanly on wiped OS media (or provision a clean server).
3. **Select the last clean snapshot offline:** Using an isolated/clean machine, list `.fvbkp` snapshots from your **immutable off-site destination** and pick the newest snapshot created *before* the infection timestamp. Verify it with `python -m app.cli backup verify <archive>` and confirm `storage_data` blobs inside match historical sizes.
4. **Restore onto the clean host:** Follow Scenario B above using the verified clean snapshot.
5. **Rotate all server secrets & credentials:**
   - Generate a fresh `.env.production` via `./infra/scripts/generate-secrets.sh` (`SERVER_SECRET_KEY`, `POSTGRES_PASSWORD`, and a new `BACKUP_PASSPHRASE`).
   - Rotate WireGuard keys (`server_private.key` and peer keys) and SSH authorized keys.
   - Because `SERVER_SECRET_KEY` rotates, existing TOTP secrets should be re-enrolled on user accounts (`users.mfa_enabled`) or migrated safely, and all family members should log out old sessions (`Revoke All Other Sessions`) and inspect `/audit` for unauthorized activity before the attack.

### Honest E2EE Recovery Limitation

Server backups restore **encrypted blobs** (`storage_data`) and **encrypted key backups** (`user_identity_keys`, `document_key_wraps`). Neither the administrator nor an `.fvbkp` backup can decrypt a document if a user loses **both** their Vault Passphrase and their 24-character Recovery Code.

---

## 7. Automated Restoration Testing

Every build verifies full end-to-end disaster recovery automatically in [backend/tests/test_reliability_and_recovery.py](backend/tests/test_reliability_and_recovery.py):
- Creates a live app instance, registers a user, and uploads an `FVENC01`-encrypted document (`ciphertext_sha256` verified).
- Builds a `FVBKP01` backup archive (`create_backup_archive`) with embedded `manifest.json`.
- Simulates catastrophic storage corruption (`corrupted_blobs`) and DB/disk erasure.
- Executes `heal_storage_from_backup` and `restore_full_system`, boots a fresh FastAPI application from the restored database + storage, logs in, downloads the restored document over HTTP, and confirms identical ciphertext & SHA-256 integrity.

For periodic live drills on the home server, run:

```bash
./infra/scripts/restore-drill.sh /app/backups/familyvault-YYYYMMDD-HHMMSSZ.fvbkp
```
