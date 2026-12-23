/** High-level client vault key lifecycle & strictly in-memory key store. */

import {
  type WrappedPrivateKeyEnvelope,
  generateIdentityKeyPair,
  unwrapPrivateKeyWithSecret,
  wrapPrivateKeyWithSecret,
} from "./asymmetric";
import {
  type Argon2idParams,
  CRYPTO_FORMAT_VERSION,
  DEFAULT_ARGON2ID_PARAMS,
  IDENTITY_KEY_ALGORITHM,
  KDF_SALT_BYTES,
} from "./constants";
import { fromBase64, wipeBytes } from "./encoding";
import {
  decodeRecoveryCode,
  deriveKeyArgon2id,
  deriveSubkeyHkdfSha256,
  generateRandomBytes,
  generateRecoveryCode,
} from "./kdf";

export interface PassphraseBackupPayload extends WrappedPrivateKeyEnvelope {
  kdf: "argon2id";
  kdfParams: Argon2idParams;
}

export interface RecoveryBackupPayload extends WrappedPrivateKeyEnvelope {
  kdf: "hkdf-sha256";
}

export interface ClientKeyBundleUpload {
  keyVersion: number;
  algorithm: string;
  publicKeySpkiB64: string;
  encryptedPrivateKeyPassphrase: PassphraseBackupPayload;
  encryptedPrivateKeyRecovery: RecoveryBackupPayload;
}

export interface UnlockedVaultKey {
  userId: string;
  keyVersion: number;
  publicKeySpkiB64: string;
  privateKeyPkcs8: Uint8Array;
}

/**
 * Holds unlocked identity key material strictly in volatile JavaScript memory.
 * Never persists private keys to localStorage or sessionStorage.
 */
export class InMemoryKeyStore {
  private unlocked: UnlockedVaultKey | null = null;

  setUnlocked(key: UnlockedVaultKey): void {
    this.lock();
    this.unlocked = {
      ...key,
      privateKeyPkcs8: new Uint8Array(key.privateKeyPkcs8),
    };
  }

  getUnlocked(): UnlockedVaultKey | null {
    return this.unlocked;
  }

  isUnlockedForUser(userId: string): boolean {
    return this.unlocked !== null && this.unlocked.userId === userId;
  }

  lock(): void {
    if (this.unlocked) {
      wipeBytes(this.unlocked.privateKeyPkcs8);
      this.unlocked = null;
    }
  }
}

export async function initializeVaultKeyBundle(params: {
  userId: string;
  passphrase: string;
  keyVersion?: number;
  kdfParams?: Argon2idParams;
}): Promise<{
  bundle: ClientKeyBundleUpload;
  recoveryCode: string;
  unlocked: UnlockedVaultKey;
}> {
  const keyVersion = params.keyVersion ?? CRYPTO_FORMAT_VERSION;
  const kdfParams = params.kdfParams ?? DEFAULT_ARGON2ID_PARAMS;

  const { publicKeySpkiB64, privateKeyPkcs8 } = await generateIdentityKeyPair();
  const kdfSalt = generateRandomBytes(KDF_SALT_BYTES);
  const passphraseKek = deriveKeyArgon2id(params.passphrase, kdfSalt, kdfParams);

  const recoverySalt = generateRandomBytes(KDF_SALT_BYTES);
  const { recoveryCode, recoverySecret } = generateRecoveryCode();
  const recoveryKek = await deriveSubkeyHkdfSha256(
    recoverySecret,
    recoverySalt,
    "familyvault-v1-recovery-kek",
  );

  try {
    const passphraseEnvelope = await wrapPrivateKeyWithSecret({
      privateKeyPkcs8,
      wrappingKeyBytes: passphraseKek,
      salt: kdfSalt,
      userId: params.userId,
      keyVersion,
      purpose: "passphrase",
    });

    const recoveryEnvelope = await wrapPrivateKeyWithSecret({
      privateKeyPkcs8,
      wrappingKeyBytes: recoveryKek,
      salt: recoverySalt,
      userId: params.userId,
      keyVersion,
      purpose: "recovery",
    });

    return {
      bundle: {
        keyVersion,
        algorithm: IDENTITY_KEY_ALGORITHM,
        publicKeySpkiB64,
        encryptedPrivateKeyPassphrase: {
          ...passphraseEnvelope,
          kdf: "argon2id",
          kdfParams,
        },
        encryptedPrivateKeyRecovery: {
          ...recoveryEnvelope,
          kdf: "hkdf-sha256",
        },
      },
      recoveryCode,
      unlocked: {
        userId: params.userId,
        keyVersion,
        publicKeySpkiB64,
        privateKeyPkcs8,
      },
    };
  } finally {
    wipeBytes(passphraseKek);
    wipeBytes(recoverySecret);
    wipeBytes(recoveryKek);
  }
}

export async function unlockVaultWithPassphrase(params: {
  userId: string;
  keyVersion: number;
  publicKeySpkiB64: string;
  passphraseBackup: PassphraseBackupPayload;
  passphrase: string;
}): Promise<UnlockedVaultKey> {
  const salt = fromBase64(params.passphraseBackup.salt);
  const kek = deriveKeyArgon2id(params.passphrase, salt, params.passphraseBackup.kdfParams);

  try {
    const privateKeyPkcs8 = await unwrapPrivateKeyWithSecret({
      envelope: params.passphraseBackup,
      wrappingKeyBytes: kek,
      userId: params.userId,
      keyVersion: params.keyVersion,
      purpose: "passphrase",
    });

    return {
      userId: params.userId,
      keyVersion: params.keyVersion,
      publicKeySpkiB64: params.publicKeySpkiB64,
      privateKeyPkcs8,
    };
  } finally {
    wipeBytes(kek);
  }
}

export async function recoverVaultWithCode(params: {
  userId: string;
  keyVersion: number;
  publicKeySpkiB64: string;
  recoveryBackup: RecoveryBackupPayload;
  recoveryCode: string;
  newPassphrase: string;
  kdfParams?: Argon2idParams;
}): Promise<{
  unlocked: UnlockedVaultKey;
  newPassphraseBackup: PassphraseBackupPayload;
}> {
  const kdfParams = params.kdfParams ?? DEFAULT_ARGON2ID_PARAMS;
  const recoverySecret = decodeRecoveryCode(params.recoveryCode);
  const recoverySalt = fromBase64(params.recoveryBackup.salt);
  const recoveryKek = await deriveSubkeyHkdfSha256(
    recoverySecret,
    recoverySalt,
    "familyvault-v1-recovery-kek",
  );

  let privateKeyPkcs8: Uint8Array;
  try {
    privateKeyPkcs8 = await unwrapPrivateKeyWithSecret({
      envelope: params.recoveryBackup,
      wrappingKeyBytes: recoveryKek,
      userId: params.userId,
      keyVersion: params.keyVersion,
      purpose: "recovery",
    });
  } finally {
    wipeBytes(recoverySecret);
    wipeBytes(recoveryKek);
  }

  const newSalt = generateRandomBytes(KDF_SALT_BYTES);
  const newPassphraseKek = deriveKeyArgon2id(params.newPassphrase, newSalt, kdfParams);
  try {
    const wrapped = await wrapPrivateKeyWithSecret({
      privateKeyPkcs8,
      wrappingKeyBytes: newPassphraseKek,
      salt: newSalt,
      userId: params.userId,
      keyVersion: params.keyVersion,
      purpose: "passphrase",
    });

    return {
      unlocked: {
        userId: params.userId,
        keyVersion: params.keyVersion,
        publicKeySpkiB64: params.publicKeySpkiB64,
        privateKeyPkcs8,
      },
      newPassphraseBackup: {
        ...wrapped,
        kdf: "argon2id",
        kdfParams,
      },
    };
  } finally {
    wipeBytes(newPassphraseKek);
  }
}
