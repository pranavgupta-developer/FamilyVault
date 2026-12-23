# FamilyVault Threat Model (STRIDE Review)

> **Last Reviewed:** Phase 7 — Security Hardening  
> **Scope:** Client browser crypto, FastAPI backend, PostgreSQL metadata, self-hosted blob storage, and encrypted backups.

---

## 1. Assets & Trust Boundaries

| Asset | Confidentiality Requirement | Where Stored |
| --- | --- | --- |
| Plaintext Documents | **Highest** (owner & authorized recipients only) | Browser RAM only (never on server) |
| Document Encryption Keys (DEKs) | **Highest** (wrapped per recipient) | Unwrapped in RAM; stored wrapped on server |
| Identity Private Keys | **Highest** (user only) | Unwrapped in `InMemoryKeyStore` RAM; Argon2id/HKDF-wrapped backup in DB |
| Passwords & TOTP MFA Seeds | **High** | Argon2id password hashes & Fernet-encrypted TOTP seeds in DB |
| Session & CSRF Tokens | **High** | Random 256-bit tokens; SHA-256 hashed in DB, `HttpOnly` cookie |
| Searchable Metadata (`title`, `category`, `tags`, `expiration_date`) | **Medium** (family-scoped authorization) | PostgreSQL |

---

## 2. STRIDE Analysis & Mitigations

### Spoofing
- **Risk:** Credential stuffing, brute-force logins, session hijacking.
- **Mitigations:** Argon2id password hashing, constant-time dummy verification on missing accounts, sliding-window rate limiting (`429` on `/auth/login`, `/auth/login/mfa`, `/auth/register*`), optional RFC 6238 TOTP MFA (`mfa_challenges`), `HttpOnly` + `SameSite=Lax` cookies, per-session & "revoke all other sessions" controls.

### Tampering
- **Risk:** Modifying encrypted files on disk/in transit, CSRF state changes, swapping wrapped DEKs across documents.
- **Mitigations:**
  - AES-256-GCM authenticated encryption + AAD binding (`documentId`, `keyVersion`, `recipientUserId`) in `FVENC01` envelopes.
  - SHA-256 verification on upload (`put_encrypted_blob`), disk read (`read_encrypted_blob`), and client pre-decryption (`decryptDownloadedDocument`).
  - Double-submit CSRF protection (`familyvault_csrf` cookie + `X-CSRF-Token` header verified with `secrets.compare_digest`).
  - Backup archives (`FVBKP01`) use Argon2id + AES-256-GCM authentication tags.

### Repudiation
- **Risk:** Denying login attempts, sharing grants, key revocations, or deletions.
- **Mitigations:** Immutable `audit_logs` table recording auth, MFA, session, device, key, document, and sharing actions with IP, timestamp, and outcome (never logging secrets or plaintext contents).

### Information Disclosure
- **Risk:** Compromised home server disk, curious administrator, XSS token theft, external SMTP leakage, cross-family IDOR.
- **Mitigations:**
  - Client-side E2EE ensures server disk and database backups contain only `FVENC01` ciphertext and wrapped DEKs.
  - Private keys are never placed in `localStorage` or `sessionStorage` and are wiped from RAM on `lock()` / `logout()`.
  - Family administrators cannot view or decrypt other members' private documents (`403`).
  - SMTP email alerts send only reminder counts—never document titles, categories, or contents.
  - `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy` headers harden browser execution.

### Denial of Service
- **Risk:** Storage quota exhaustion, upload floods, login floods.
- **Mitigations:** Per-user storage quotas (`413`), max upload size caps (`MAX_UPLOAD_SIZE_BYTES`), and sliding-window API/auth rate limits (`429`).

### Elevation of Privilege
- **Risk:** `viewer` uploading documents, `member` inviting/removing family members, removed member retaining share access, cross-family IDOR.
- **Mitigations:** Reusable FastAPI dependencies (`FamilyMemberDep`, `FamilyAdminDep`, `require_family_roles`), active-membership checks on every document/share/public-key query, and immediate deletion of `DocumentKeyWrap` rows upon share revocation.

---

## 3. Residual Risks & Penetration-Testing Preparation

### Known Residual Risks
1. **Unencrypted Searchable Metadata:** `title`, `category`, `tags`, and `expiration_date` are visible to anyone with direct PostgreSQL host access. Users are advised not to place sensitive ID numbers inside titles or tags.
2. **Post-Decryption Endpoint Risk:** E2EE cannot prevent an already-authorized recipient (or compromised client device) from saving decrypted bytes locally prior to revocation.
3. **In-Memory Rate Limiter Scope:** Current rate limiter is per-process in-memory (appropriate for single-node home server Docker deployment; multi-worker deployments require Redis or reverse-proxy rate limiting).

### Pre-Production Verification Checklist
- Verify `SERVER_SECRET_KEY` is >= 32 random bytes and `APP_ENV=production` enables `Secure` cookies and HSTS.
- Confirm PostgreSQL port `5432` is never bound to `0.0.0.0` or exposed outside the home server / WireGuard tunnel.
- Run `pip-audit --skip-editable`, `npm audit`, `pytest`, and `vitest` before each release.
- Test cross-account IDOR, CSRF rejection, rate limit `429`, plaintext upload rejection, and ciphertext bit-flip detection.
