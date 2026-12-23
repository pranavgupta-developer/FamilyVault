# Development Progress

## Phase Status Overview

| Phase | Title | Status | Notes |
| --- | --- | --- | --- |
| Phase 0 | Requirements and Architecture | Deferred by user | User opted to proceed directly through phased implementation |
| Phase 1 | Development Environment and Project Foundation | **Completed** | Repo, FastAPI, SQLAlchemy/Alembic, React/Vite, Docker Compose, CI, docs |
| Phase 2 | Authentication and Family Management | **Completed** | Accounts, Argon2id, HttpOnly sessions, families, invitations, roles, isolation tests, UI |
| Phase 3 | Cryptographic Foundation | **Completed** | Client Argon2id + Web Crypto AES-256-GCM + ECDH P-256 wrapping, recovery codes, key/device APIs, test vectors, UI |
| Phase 4 | Document Storage and Management | **Completed** | Encrypted uploads/downloads, randomized blob storage, 14 categories, tags, soft delete/restore, quotas, integrity checks, UI |
| Phase 5 | Secure Document Sharing | **Completed** | Selected-member & family-wide sharing, client DEK wrapping, view vs download permissions, expiration, revocation, isolation tests, UI |
| Phase 6 | Search, Preview and Notifications | **Completed** | Metadata search/filtering/sorting, recently accessed tracking, category counts, in-browser preview, expiration reminders, privacy-safe SMTP, UI |
| Phase 7 | Security Hardening | **Completed** | TOTP MFA, CSRF protection, rate limiting, CSP/HSTS/Permissions-Policy headers, persistent audit logs, backup encryption (`FVBKP01`), `pip-audit`, `THREAT_MODEL.md`, `SECURITY.md` |
| Phase 8 | Home Server Deployment | **Completed** | `docker-compose.prod.yml`, Caddy HTTPS reverse proxy, WireGuard VPN & UFW firewall templates, `TrustedHostMiddleware`, `/health/metrics`, background worker (`app.worker`), backup CLI (`app.cli`), operational scripts, `DEPLOYMENT.md` |
| Phase 9 | Reliability and Recovery | **Completed** | GFS retention, `manifest.json` integrity, `storage verify`/`heal`, `restore --full`, independent off-site sync (`offsite-sync.sh`), ransomware playbook (`BACKUP_AND_RECOVERY.md`), end-to-end restoration test |
| **Phase 10** | **Optional AI Features** | **Completed** | Opt-in 100% client-side PDF/OCR extraction, document classification, metadata extraction, user-scoped HKDF+HMAC duplicate detection (`3e500f23ca01`), natural-language search parsing, and local extractive summaries |

---

## Phase 10 Deliverables Checklist

- [x] Strictly on-device browser AI engine (`frontend/src/lib/ai/ocr.ts`, `intelligence.ts`, `preferences.ts`) with zero external AI calls and full offline functionality
- [x] Optional zero-knowledge keyed HMAC duplicate detection (`documents.plaintext_fingerprint` via Alembic migration `3e500f23ca01`) derived in browser memory from the user's Vault Key
- [x] Upload-time classification, metadata/expiry extraction, duplicate warning, natural-language query bar, and decrypted preview summary in `DocumentsPage` & `DocumentPreviewPanel`
- [x] Opt-in AI toggle & privacy disclosure card in `SecurityPage` (`/security`)
- [x] Unit & UI tests (`frontend/src/lib/ai/ai.test.ts`, `App.test.tsx`, `backend/tests/test_documents_and_storage.py`)

- [x] Recovery & integrity engine (`backend/app/modules/storage/recovery.py`): zero-PII `manifest.json`, Grandfather-Father-Son (daily/weekly/monthly) retention, live `reconcile_storage_and_database`, single-blob `heal_storage_from_backup`, and `restore_full_system`
- [x] Upgraded `backend/app/cli.py`, `backend/app/core/config.py`, and `backend/app/api/v1/health.py` (`phase=9`) with `backup create` (GFS + manifest), `backup verify`, `restore --full`, `storage verify`, and `storage heal`
- [x] Independent zero-knowledge off-site sync script (`infra/scripts/offsite-sync.sh`) & live storage audit wrapper (`infra/scripts/storage-check.sh`)
- [x] Comprehensive [BACKUP_AND_RECOVERY.md](BACKUP_AND_RECOVERY.md) covering 3-2-1 strategy, GFS retention, off-site sync, storage failure healing, full disaster recovery, and ransomware recovery planning
- [x] Automated end-to-end restoration tests in `backend/tests/test_reliability_and_recovery.py` + live CLI restoration drill

- [x] Production `Settings` secret-file support (`_FILE`), `TrustedHostMiddleware`, and proxy client-IP awareness in `backend/app/core/config.py` & `backend/app/main.py`
- [x] Non-sensitive monitoring endpoint `/health/metrics` in `backend/app/api/v1/health.py` (`phase=8`)
- [x] Background maintenance worker (`backend/app/worker.py`) for hourly expiration alerts & expired session/MFA challenge pruning
- [x] Operational encrypted backup CLI (`backend/app/cli.py`) supporting `pg_dump`/SQLite + `storage_data` -> `FVBKP01` archives, SHA-256 verification, and retention pruning
- [x] Production `docker-compose.prod.yml` with isolated `internal: true` backend network, non-root read-only containers, Caddy TLS reverse proxy (`infra/caddy/Caddyfile`), `worker`, and automated `backup` services
- [x] WireGuard split-tunnel template (`infra/wireguard/wg0.conf.example`), Linux hardening & UFW scripts (`infra/linux/`), secret generator, healthcheck monitor, backup/restore drill scripts (`infra/scripts/`), and `infra/monitoring/prometheus.yml.example`
- [x] Comprehensive [DEPLOYMENT.md](DEPLOYMENT.md) covering hardware sizing, SSD/HDD & RAID limitations, UPS power-loss recovery, WireGuard external network testing, and full server disaster recovery

- [x] RFC 6238 TOTP MFA (`pyotp`), Fernet-encrypted TOTP secrets at rest, `MfaChallenge` login flow, and MFA UI in `/login` and `/security`
- [x] Double-submit CSRF protection (`familyvault_csrf` cookie + `X-CSRF-Token` header) across backend middleware and frontend API client
- [x] Sliding-window rate limiting (`429 Too Many Requests` + `Retry-After`) on auth and API endpoints
- [x] Enhanced security headers (`Content-Security-Policy`, `Permissions-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, production `HSTS`) in FastAPI & Nginx
- [x] Session revocation (`Revoke All Other Sessions` + per-session revocation)
- [x] Persistent `AuditLog` (`audit_logs` table, Alembic migration `b7b93349535b`) + `/audit` UI
- [x] Encrypted backup archive builder/verifier (`FVBKP01`, Argon2id + AES-256-GCM) in `backend/app/modules/storage/backup.py`
- [x] Dependency vulnerability scanning (`pip-audit --skip-editable` in CI and verified locally with 0 known vulnerabilities)
- [x] [THREAT_MODEL.md](THREAT_MODEL.md) and [SECURITY.md](SECURITY.md)
