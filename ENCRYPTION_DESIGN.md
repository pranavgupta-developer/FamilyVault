# FamilyVault End-to-End Encryption Design (v1)

> **Status:** Implemented & unit-tested in **Phase 3 — Cryptographic Foundation**.  
> **Rule:** The FamilyVault backend never receives plaintext documents, document encryption keys (DEKs), private identity keys, vault passphrases, or recovery codes.

---

## 1. Cryptographic Primitives & Libraries

All primitives use standard, peer-reviewed implementations—no custom cryptographic algorithms:

| Purpose | Algorithm / Construction | Implementation |
| --- | --- | --- |
| Password-based KDF (client) | **Argon2id** (`m=65536 KiB`, `t=3`, `p=1`, `dkLen=32`) | `@noble/hashes/argon2.js` |
| Subkey Derivation | **HKDF-SHA-256** | Browser Web Crypto API (`crypto.subtle`) |
| Document & Backup Cipher | **AES-256-GCM** (12-byte random IV, 128-bit auth tag, AAD) | Browser Web Crypto API (`crypto.subtle`) |
| Account Identity Keys | **ECDH P-256** (`SPKI` public / `PKCS#8` private) | Browser Web Crypto API (`crypto.subtle`) |
| Recipient Key Wrapping | Ephemeral-Static **ECDH P-256 + HKDF-SHA-256 + AES-256-GCM** | Browser Web Crypto API (`crypto.subtle`) |
| Device Registration Keys | **ECDSA P-256** (non-extractable `CryptoKey` in browser) | Browser Web Crypto API (`crypto.subtle`) |

---

## 2. Key Hierarchy

```text
User Vault Passphrase ──► Argon2id (16B salt) ──► PassphraseKEK
                                                       │
                                      AES-256-GCM + AAD (userId, keyVersion, "passphrase")
                                                       ▼
Account Identity Key Pair (ECDH P-256, v1):
  ├── Public Key (SPKI) ──────────────────────► Stored on server (shared only with family members)
  └── Private Key (PKCS#8) ◄──────────────────► Wrapped twice (Passphrase backup & Recovery backup)
                                                       ▲
                                      AES-256-GCM + AAD (userId, keyVersion, "recovery")
                                                       │
256-bit Recovery Code (FV1-...) ──► HKDF-SHA-256 ──► RecoveryKEK
   (Shown ONCE offline; NEVER stored on server)

Per-Document Random DEK (256-bit)
  ├── Encrypts document bytes ──► Versioned Envelope ("FVENC01" + v1 + alg + 12B IV + ciphertext + 16B tag)
  └── Wrapped per authorized recipient via Ephemeral ECDH P-256 + HKDF-SHA-256 + AES-256-GCM
```

---

## 3. Versioned Document Envelope Format (`FVENC01`)

| Offset | Length | Field | Purpose |
| --- | --- | --- | --- |
| `0` | 7 bytes | Magic (`FVENC01`) | Identifies FamilyVault encrypted file format |
| `7` | 1 byte | Format Version (`1`) | Enables future algorithm/format migration |
| `8` | 1 byte | Cipher ID (`1` = AES-256-GCM) | Identifies symmetric authenticated cipher |
| `9` | 12 bytes | Random IV / Nonce | Unique 96-bit nonce generated per encryption |
| `21` | `N + 16` bytes | Ciphertext + 128-bit GCM Tag | Encrypted document bytes + integrity tag |

- **Additional Authenticated Data (AAD):** `familyvault-doc-v1|<documentId>|<keyVersion>` binds the ciphertext to its document identifier and key version so ciphertext cannot be transplanted across documents.

---

## 4. Browser Memory & Key Storage Policy

- **Never use `localStorage` or `sessionStorage`** for private keys, passphrases, recovery codes, or DEKs.
- Unlocked private key material is stored strictly in volatile JavaScript memory inside `InMemoryKeyStore` ([vault.ts](frontend/src/lib/crypto/vault.ts)) and zeroed (`Uint8Array.fill(0)`) on `lock()` or `logout()`.
- Encrypted key backups (`encrypted_private_key_passphrase` and `encrypted_private_key_recovery`) live in PostgreSQL so users can unlock from any trusted browser without exposing plaintext keys to the server.

---

## 5. Account Recovery & Known Limitations

1. **Recovery Code Flow:** During vault initialization or rotation, the browser generates a 256-bit random recovery secret formatted as `FV1-XXXX-...` and wraps the private identity key under `RecoveryKEK`.
2. **Passphrase Reset Without Data Loss:** Entering the Recovery Code decrypts the private identity key locally in the browser and re-wraps it under a new Argon2id-derived `PassphraseKEK`, uploading only the updated ciphertext to the server.
3. **Explicit Limitation:** There is **no hidden server-side master decryption key**. If a user loses **both** their Vault Passphrase **and** their offline Recovery Code, their private documents cannot be decrypted by server administrators or family administrators.
4. **Revocation Limitation:** Revoking an identity key or device blocks future access and future DEK wrapping, but E2EE cannot erase plaintext copies or keys that an already-authorized recipient or compromised device previously downloaded before revocation.

---

## 6. Test Vectors & Security Validation

Deterministic test vectors and negative security tests live in [test-vectors.ts](frontend/src/lib/crypto/test-vectors.ts) and [crypto.test.ts](frontend/src/lib/crypto/crypto.test.ts), verifying:
- Known-answer Argon2id KDF and AES-256-GCM envelope vectors.
- Rejection of modified ciphertext, wrong DEKs, and mismatched AAD.
- Rejection of invalid nonce lengths and truncated/corrupted/unsupported envelope headers.
- Ephemeral-static ECIES wrapping/unwrapping and unauthorized recipient rejection.
- Recovery failure handling (invalid/wrong recovery codes) and volatile memory zeroing.
