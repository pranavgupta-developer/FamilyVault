# FamilyVault Security Policy & Controls

## Core Security Guarantees

1. **End-to-End Encryption:** Documents are encrypted in the browser (`FVENC01`: AES-256-GCM + unique 12-byte IVs + AAD) before upload. The backend rejects uploads lacking the `FVENC01` header (`400 plaintext_or_invalid_envelope_rejected`).
2. **Zero-Knowledge Key Management:** Private identity keys are wrapped client-side via Argon2id (`PassphraseKEK`) and HKDF-SHA-256 (`RecoveryKEK`), held in volatile memory only (`InMemoryKeyStore`), and never stored in `localStorage`.
3. **Authentication & Session Hardening:**
   - Passwords hashed with Argon2id (`argon2-cffi`).
   - Optional RFC 6238 TOTP MFA (`pyotp`), with TOTP seeds encrypted at rest via HKDF-derived Fernet keys (`SERVER_SECRET_KEY`).
   - Opaque 256-bit sessions stored as SHA-256 hashes in PostgreSQL and delivered in `HttpOnly`, `SameSite=Lax` cookies.
   - Double-submit CSRF protection (`familyvault_csrf` cookie + `X-CSRF-Token` header).
   - Sliding-window rate limiting on auth and API routes.
4. **Authorization & Isolation:** Strict per-family membership enforcement (`FamilyMemberDep`, `FamilyAdminDep`), owner-only document management, and immediate deletion of recipient `DocumentKeyWrap` rows on share revocation.
5. **Auditability & Backups:** Persistent `audit_logs` without secrets or plaintext contents, structured JSON logs with automatic secret redaction, and `FVBKP01` Argon2id + AES-256-GCM encrypted backup archives.

---

## Reporting & Remediation Practices

- Never commit `.env`, database files, `storage_data/`, or real family documents to Git.
- Rotate `SERVER_SECRET_KEY` and `POSTGRES_PASSWORD` if host compromise is suspected (note: rotating `SERVER_SECRET_KEY` invalidates encrypted TOTP seeds requiring MFA re-enrollment).
- Run dependency vulnerability checks regularly:
  - Backend: `cd backend && .venv/bin/pip-audit --skip-editable`
  - Frontend: `cd frontend && npm audit --audit-level=high`
