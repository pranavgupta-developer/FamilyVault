# Changelog

All notable changes to FamilyVault will be documented in this file.

## [0.10.0] - Phase 10: Optional AI Features

### Added
- **On-Device Browser AI & OCR (`frontend/src/lib/ai/`):** Added local PDF literal/`FlateDecode` text extraction, Chromium `TextDetector` support (`ocr.ts`), weighted 14-category classification, expiry/tag metadata extraction, Aadhaar/PAN identifier redaction, natural-language search parsing, and extractive document summarization (`intelligence.ts`).
- **Privacy-Preserving Keyed Duplicate Detection (`documents.plaintext_fingerprint`, migration `3e500f23ca01`):** Browser derives a user-scoped HMAC-SHA256 key via HKDF-SHA256 from the unlocked Vault Key so duplicates match across sessions without exposing raw file hashes or leaking cross-user links.
- **Opt-In Controls & UI Integration (`DocumentsPage`, `DocumentPreviewPanel`, `SecurityPage`):** Added upload-time suggestions, local duplicate warnings, natural-language search bar, preview summary panel, and explicit enable/disable toggle under `/security`.
- **Tests (`frontend/src/lib/ai/ai.test.ts`, `backend/tests/test_documents_and_storage.py`):** Verified PDF text extraction, classification, expiry parsing, user-scoped HMAC unlinkability, ID redaction, NL query translation, and optional fingerprint persistence.

## [0.9.0] - Phase 9: Reliability and Recovery

### Added
- **Recovery & Retention Engine (`backend/app/modules/storage/recovery.py`):** Added zero-PII `manifest.json` generation & verification inside `FVBKP01` archives, Grandfather-Father-Son (`daily`/`weekly`/`monthly`) retention policy (`apply_gfs_retention`), DB-vs-disk ciphertext reconciliation (`reconcile_storage_and_database`), bit-rot/missing-blob healing (`heal_storage_from_backup`), and full DB+storage restoration (`restore_full_system`).
- **Operational CLI & Config (`backend/app/cli.py`, `core/config.py`, `api/v1/health.py`):** Added `--clean --if-exists` PostgreSQL dumps, `storage verify`, `storage heal`, `restore --full`, GFS settings, and `phase=9` health/metrics metadata.
- **Off-Site Sync & Storage Audit Scripts (`infra/scripts/offsite-sync.sh`, `infra/scripts/storage-check.sh`):** Added append-only zero-knowledge off-site ciphertext sync (`local_drive`, `rsync_ssh`, `rclone`) and storage integrity check wrapper.
- **Documentation & Actual Restoration Tests (`BACKUP_AND_RECOVERY.md`, `backend/tests/test_reliability_and_recovery.py`):** Documented 3-2-1 backups, ransomware recovery playbook, and verified end-to-end catastrophic loss -> full recovery -> API download roundtrip.

## [0.8.0] - Phase 8: Home Server Deployment

### Added
- **Production Hardening & Monitoring (`backend/app/core/config.py`, `main.py`, `api/v1/health.py`):** Added `_FILE` secret-file loading, placeholder secret rejection in production, `TrustedHostMiddleware`, proxy-aware rate-limit IP extraction (`X-Real-IP`/`X-Forwarded-For`), and non-sensitive `GET /health/metrics`.
- **Background Worker & Backup CLI (`backend/app/worker.py`, `backend/app/cli.py`, `backend/Dockerfile`):** Added `postgresql-client` (`pg_dump`) to the backend image, standalone periodic maintenance worker for expiration notifications & auth cleanup, and CLI commands for encrypted `FVBKP01` backup creation, SHA-256 verification, retention pruning, and safe extraction.
- **Home-Server Infrastructure (`docker-compose.prod.yml`, `.env.production.example`, `infra/`):** Added isolated `internal: true` backend Docker network, Caddy TLS reverse proxy (`infra/caddy/Caddyfile`), WireGuard split-tunnel template (`infra/wireguard/wg0.conf.example`), Ubuntu/Debian hardening & UFW scripts (`infra/linux/`), Prometheus scrape template, secret generator, healthcheck monitor, and restore drill scripts.
- **Documentation (`DEPLOYMENT.md`):** Documented hardware specifications, SSD/HDD & RAID limitations, UPS power-loss recovery, WireGuard remote-access setup, external network verification checklist, and disaster recovery steps.

## [0.7.0] - Phase 7: Security Hardening

### Added
- **TOTP MFA (`backend/app/modules/auth/`):** `MfaChallenge` model, encrypted TOTP seeds at rest, `/auth/mfa/setup`, `/auth/mfa/verify-setup`, `/auth/mfa/disable`, `/auth/login/mfa`, and MFA UI in `LoginPage` & `SecurityPage`.
- **CSRF, Rate Limiting & Headers (`backend/app/main.py`, `core/rate_limit.py`, `frontend/nginx.conf`):** Double-submit CSRF validation, sliding-window rate limiter (`429`), CSP, `Permissions-Policy`, and production HSTS.
- **Persistent Audit Logs (`backend/app/modules/audit/`, `frontend/src/pages/audit-page.tsx`):** `AuditLog` table, Alembic migration `b7b93349535b_phase7_mfa_and_audit_logs.py`, personal & family-admin audit history endpoints, and `/audit` UI.
- **Encrypted Backups (`backend/app/modules/storage/backup.py`):** `FVBKP01` Argon2id + AES-256-GCM encrypted backup archive creation and path-safe restoration.
- **CI & Docs:** Added `pip-audit --skip-editable` to `.github/workflows/ci.yml`, plus `THREAT_MODEL.md` and `SECURITY.md`.

## [0.6.0] - Phase 6: Search, Preview and Notifications

### Added
- **Search, Filtering, Sorting & Access Tracking (`backend/app/modules/documents/`):** Added `GET /api/v1/families/{family_id}/documents/search`, `categories/summary`, `GET /api/v1/dashboard/summary`, and `last_accessed_at` tracking via Alembic migration `5264b58d1577_phase6_search_access_and_notifications.py`.
- **Expiration Reminders & Privacy-Safe Email (`backend/app/modules/notifications/`):** Added `Notification` model, idempotent 30/7/0-day reminder generation (`POST /api/v1/notifications/check-expirations`), read/unread management, and optional `EmailNotifier` SMTP digest alerts without leaking document metadata.
- **Frontend UI (`frontend/src/pages/`):** Added `CategoriesPage` (`/categories`), `NotificationsPage` (`/notifications`), enhanced `DashboardPage` (`/dashboard`), and sorting/tag/URL-category filters on `DocumentsPage`.
- **Tests:** Added `backend/tests/test_search_and_notifications.py` (including mocked SMTP privacy verification) and frontend `/notifications` UI test (`App.test.tsx`).

## [0.5.0] - Phase 5: Secure Document Sharing

### Added
- **Sharing Module (`backend/app/modules/sharing/`):** `DocumentShare` model, Alembic migration `67ad6e104898_phase5_document_shares.py`, selected-member & family-wide shares, expiration enforcement, `view` vs `download` permission enforcement across `/view` and `/download`, share revocation + `make-private` purging non-owner `DocumentKeyWrap` rows, and `/api/v1/shared-with-me`.
- **Family Public-Keys Batch Endpoint (`backend/app/modules/keys/`):** `GET /api/v1/families/{family_id}/public-keys` for wrapping DEKs across family members.
- **Frontend Sharing & Shared With Me (`frontend/src/pages/`):** `wrapDocumentKeyForRecipients` in `lib/crypto/documents.ts`, `DocumentSharePage` (`/families/:familyId/documents/:documentId/share`), and `SharedWithMePage` (`/shared`).
- **Tests:** Multi-account sharing, permission escalation, expiration, revocation, and member-removal isolation tests (`backend/tests/test_sharing.py`) plus multi-recipient ECIES wrapping & UI tests (`crypto.test.ts`, `App.test.tsx`).

## [0.4.0] - Phase 4: Document Storage and Management

### Added
- **Encrypted Blob Storage (`backend/app/modules/storage/`):** `LocalBlobStorage` persisting ciphertext under randomized UUID `.bin` object keys with atomic writes, path-traversal validation, and SHA-256 integrity verification on write and read.
- **Documents Module (`backend/app/modules/documents/`):** `Document` and `DocumentKeyWrap` models, 14 family document categories, PDF/JPEG/PNG validation, `FVENC01` plaintext-rejection guard, owner-only isolation, soft delete/restore/permanent purge, storage quotas, and Alembic migration `6c45203ed401_phase4_documents_and_key_wraps.py`.
- **Frontend Documents Workflow (`frontend/src/lib/crypto/documents.ts`, `frontend/src/pages/documents-page.tsx`):** Browser-side file encryption before upload, SHA-256 verification and decryption before download, quota visualization, Trash/Restore, and metadata editing at `/documents`.
- **Tests:** Backend storage/quota/isolation tests (`backend/tests/test_documents_and_storage.py`) and frontend encryption/UI tests (`crypto.test.ts`, `App.test.tsx`).

## [0.3.0] - Phase 3: Cryptographic Foundation

### Added
- **Client Cryptographic Library (`frontend/src/lib/crypto/`):**
  - Argon2id key derivation (`@noble/hashes/argon2.js`) and HKDF-SHA-256 subkey derivation.
  - Versioned AES-256-GCM document envelope sealing/opening (`FVENC01`, v1) with unique 12-byte IVs and AAD binding.
  - ECDH P-256 identity key generation, ephemeral-static ECIES DEK wrapping/unwrapping, ECDSA P-256 device key generation, `FV1-...` recovery codes, and `InMemoryKeyStore` with volatile byte wiping.
- **Cryptographic Test Vectors & Security Tests (`frontend/src/lib/crypto/test-vectors.ts`, `crypto.test.ts`):** Known-answer vectors and failure tests for modified ciphertext, wrong keys, invalid nonces, corrupted envelopes, unauthorized unwrap attempts, and recovery failures.
- **Backend Keys & Devices Modules (`backend/app/modules/keys/`, `backend/app/modules/devices/`):** Opaque encrypted key backup storage, key rotation/revocation, family-scoped public-key distribution, device registration/revocation, and Alembic migration `7bd741c2e737_phase3_keys_and_devices.py`.
- **Frontend UI (`frontend/src/pages/vault-keys-page.tsx`):** Vault initialization, unlock, recovery code flow, key rotation/revocation, and trusted device management at `/keys`.
- **Documentation:** Added `ENCRYPTION_DESIGN.md`.

## [0.2.0] - Phase 2: Authentication and Family Management

### Added
- Argon2id account authentication, `HttpOnly` opaque sessions, family workspaces, hashed invitations, `admin`/`member`/`viewer` role enforcement, Alembic migration `98c0997743c9`, and multi-account isolation tests.

## [0.1.0] - Phase 1: Development Environment and Project Foundation

### Added
- Initialized Git repository, FastAPI backend foundation, React/Vite/Tailwind frontend foundation, Docker Compose, GitHub Actions CI, and baseline documentation.
