/** Versioned cryptographic constants for FamilyVault E2EE (v1). */

export const CRYPTO_FORMAT_VERSION = 1 as const;

export const DOCUMENT_ENVELOPE_MAGIC = "FVENC01" as const;
export const DOCUMENT_CIPHER_ALG_ID = 1 as const;
export const DOCUMENT_CIPHER_ALG_NAME = "AES-256-GCM" as const;

export const IDENTITY_KEY_ALGORITHM = "ECDH-P256-HKDF-SHA256-AES256GCM" as const;
export const DEVICE_KEY_ALGORITHM = "ECDSA-P256" as const;

export const AES_GCM_NONCE_BYTES = 12;
export const AES_GCM_TAG_BYTES = 16;
export const AES_KEY_BYTES = 32;
export const KDF_SALT_BYTES = 16;
export const RECOVERY_SECRET_BYTES = 32;

export interface Argon2idParams {
  m: number; // Memory in KiB
  t: number; // Time cost (iterations)
  p: number; // Parallelism
  dkLen: number; // Derived key length in bytes
}

/** Production Argon2id parameters (64 MiB, 3 iterations, 1 lane, 256-bit key). */
export const DEFAULT_ARGON2ID_PARAMS: Argon2idParams = {
  m: 65536,
  t: 3,
  p: 1,
  dkLen: AES_KEY_BYTES,
};

/** Fast Argon2id parameters reserved strictly for deterministic unit tests. */
export const TEST_ARGON2ID_PARAMS: Argon2idParams = {
  m: 1024,
  t: 1,
  p: 1,
  dkLen: AES_KEY_BYTES,
};
