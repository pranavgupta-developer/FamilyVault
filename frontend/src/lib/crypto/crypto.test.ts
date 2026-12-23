import { afterEach, describe, expect, it } from "vitest";

import {
  generateIdentityKeyPair,
  unwrapDocumentKeyAsRecipient,
  wrapDocumentKeyForRecipient,
} from "./asymmetric";
import { TEST_ARGON2ID_PARAMS } from "./constants";
import {
  decryptDownloadedDocument,
  encryptFileForUpload,
  wrapDocumentKeyForRecipients,
} from "./documents";
import { bytesToUtf8, fromHex, toHex, utf8ToBytes } from "./encoding";
import {
  CryptoIntegrityError,
  CryptoValidationError,
  decodeRecoveryCode,
  deriveKeyArgon2id,
  generateRandomBytes,
  generateRecoveryCode,
} from "./kdf";
import {
  encryptWithAesGcm,
  generateDocumentKey,
  openDocumentEnvelope,
  sealDocumentEnvelope,
} from "./symmetric";
import { ARGON2ID_VECTOR_V1, DOCUMENT_ENVELOPE_VECTOR_V1 } from "./test-vectors";
import {
  InMemoryKeyStore,
  initializeVaultKeyBundle,
  recoverVaultWithCode,
  unlockVaultWithPassphrase,
} from "./vault";

describe("FamilyVault Phase 3 Cryptographic Foundation", () => {
  afterEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
  });

  it("matches deterministic Argon2id known-answer test vector", () => {
    const derived = deriveKeyArgon2id(
      ARGON2ID_VECTOR_V1.passphrase,
      fromHex(ARGON2ID_VECTOR_V1.saltHex),
      ARGON2ID_VECTOR_V1.params,
    );
    expect(toHex(derived)).toBe(ARGON2ID_VECTOR_V1.expectedKeyHex);
  });

  it("matches deterministic AES-256-GCM versioned envelope test vector", async () => {
    const dek = fromHex(DOCUMENT_ENVELOPE_VECTOR_V1.dekHex);
    const iv = fromHex(DOCUMENT_ENVELOPE_VECTOR_V1.ivHex);
    const plaintext = utf8ToBytes(DOCUMENT_ENVELOPE_VECTOR_V1.plaintext);

    const envelope = await sealDocumentEnvelope({
      dek,
      plaintext,
      documentId: DOCUMENT_ENVELOPE_VECTOR_V1.documentId,
      keyVersion: DOCUMENT_ENVELOPE_VECTOR_V1.keyVersion,
      explicitIv: iv,
    });
    expect(toHex(envelope)).toBe(DOCUMENT_ENVELOPE_VECTOR_V1.expectedEnvelopeHex);

    const decrypted = await openDocumentEnvelope({
      dek,
      envelope: fromHex(DOCUMENT_ENVELOPE_VECTOR_V1.expectedEnvelopeHex),
      documentId: DOCUMENT_ENVELOPE_VECTOR_V1.documentId,
      keyVersion: DOCUMENT_ENVELOPE_VECTOR_V1.keyVersion,
    });
    expect(bytesToUtf8(decrypted)).toBe(DOCUMENT_ENVELOPE_VECTOR_V1.plaintext);
  });

  it("generates unique nonces and rejects modified ciphertext, incorrect keys, and wrong AAD", async () => {
    const dek = generateDocumentKey();
    const wrongDek = generateDocumentKey();
    const plaintext = utf8ToBytes("Sensitive passport scan bytes");

    const env1 = await sealDocumentEnvelope({ dek, plaintext, documentId: "doc-1" });
    const env2 = await sealDocumentEnvelope({ dek, plaintext, documentId: "doc-1" });
    // Unique 12-byte random IVs mean identical plaintexts produce distinct envelopes.
    expect(toHex(env1)).not.toBe(toHex(env2));

    // Modified ciphertext bit flip fails authentication.
    const tampered = new Uint8Array(env1);
    tampered[tampered.length - 1] ^= 0x01;
    await expect(
      openDocumentEnvelope({ dek, envelope: tampered, documentId: "doc-1" }),
    ).rejects.toThrow(CryptoIntegrityError);

    // Wrong DEK fails decryption.
    await expect(
      openDocumentEnvelope({ dek: wrongDek, envelope: env1, documentId: "doc-1" }),
    ).rejects.toThrow(CryptoIntegrityError);

    // Mismatched documentId (AAD binding) fails decryption.
    await expect(
      openDocumentEnvelope({ dek, envelope: env1, documentId: "doc-2" }),
    ).rejects.toThrow(CryptoIntegrityError);
  });

  it("rejects invalid nonces and corrupted or unsupported encrypted files", async () => {
    const dek = generateDocumentKey();
    const plaintext = utf8ToBytes("hello");
    const aad = utf8ToBytes("aad");

    // Nonce shorter or longer than 12 bytes is rejected.
    await expect(
      encryptWithAesGcm(dek, plaintext, aad, generateRandomBytes(8)),
    ).rejects.toThrow(CryptoValidationError);
    await expect(
      encryptWithAesGcm(dek, plaintext, aad, generateRandomBytes(16)),
    ).rejects.toThrow(CryptoValidationError);

    // Truncated envelope fails.
    await expect(
      openDocumentEnvelope({ dek, envelope: new Uint8Array(10), documentId: "doc-1" }),
    ).rejects.toThrow(CryptoValidationError);

    // Corrupted magic header fails.
    const valid = await sealDocumentEnvelope({ dek, plaintext, documentId: "doc-1" });
    const badMagic = new Uint8Array(valid);
    badMagic[0] = 0x00;
    await expect(
      openDocumentEnvelope({ dek, envelope: badMagic, documentId: "doc-1" }),
    ).rejects.toThrow(CryptoValidationError);

    // Unsupported format version fails.
    const badVersion = new Uint8Array(valid);
    badVersion[7] = 99;
    await expect(
      openDocumentEnvelope({ dek, envelope: badVersion, documentId: "doc-1" }),
    ).rejects.toThrow(/Unsupported cryptographic format version/);
  });

  it("wraps and unwraps DEKs asymmetrically and blocks unauthorized key access", async () => {
    const aliceKeys = await generateIdentityKeyPair();
    const bobKeys = await generateIdentityKeyPair();
    const eveKeys = await generateIdentityKeyPair();
    const dek = generateDocumentKey();

    const wrappedForBob = await wrapDocumentKeyForRecipient({
      dek,
      recipientPublicKeySpkiB64: bobKeys.publicKeySpkiB64,
      recipientUserId: "bob-user-id",
      recipientKeyVersion: 1,
      documentId: "doc-shared-1",
    });

    // Bob unwraps successfully.
    const unwrappedByBob = await unwrapDocumentKeyAsRecipient({
      wrappedKey: wrappedForBob,
      recipientPrivateKeyPkcs8: bobKeys.privateKeyPkcs8,
      recipientUserId: "bob-user-id",
      recipientKeyVersion: 1,
      documentId: "doc-shared-1",
    });
    expect(toHex(unwrappedByBob)).toBe(toHex(dek));

    // Unauthorized Eve (and even Alice's own key) cannot unwrap Bob's wrapped DEK.
    await expect(
      unwrapDocumentKeyAsRecipient({
        wrappedKey: wrappedForBob,
        recipientPrivateKeyPkcs8: eveKeys.privateKeyPkcs8,
        recipientUserId: "bob-user-id",
        recipientKeyVersion: 1,
        documentId: "doc-shared-1",
      }),
    ).rejects.toThrow(CryptoIntegrityError);

    await expect(
      unwrapDocumentKeyAsRecipient({
        wrappedKey: wrappedForBob,
        recipientPrivateKeyPkcs8: aliceKeys.privateKeyPkcs8,
        recipientUserId: "alice-user-id",
        recipientKeyVersion: 1,
        documentId: "doc-shared-1",
      }),
    ).rejects.toThrow(CryptoIntegrityError);

    // Key rotation version mismatch is rejected.
    await expect(
      unwrapDocumentKeyAsRecipient({
        wrappedKey: wrappedForBob,
        recipientPrivateKeyPkcs8: bobKeys.privateKeyPkcs8,
        recipientUserId: "bob-user-id",
        recipientKeyVersion: 2,
        documentId: "doc-shared-1",
      }),
    ).rejects.toThrow(CryptoValidationError);
  });

  it("initializes vault, unlocks with passphrase, handles recovery & failure cases, and never writes to localStorage", async () => {
    const userId = "user-123";
    const { bundle, recoveryCode, unlocked } = await initializeVaultKeyBundle({
      userId,
      passphrase: "VaultPassphrase!2026",
      kdfParams: TEST_ARGON2ID_PARAMS,
    });

    // Recovery code encodes and decodes cleanly.
    expect(recoveryCode.startsWith("FV1-")).toBe(true);
    expect(decodeRecoveryCode(recoveryCode).length).toBe(32);

    // No private key material in localStorage or sessionStorage.
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);

    // Unlocking with wrong passphrase fails.
    await expect(
      unlockVaultWithPassphrase({
        userId,
        keyVersion: bundle.keyVersion,
        publicKeySpkiB64: bundle.publicKeySpkiB64,
        passphraseBackup: bundle.encryptedPrivateKeyPassphrase,
        passphrase: "WrongPassphrase!2026",
      }),
    ).rejects.toThrow(CryptoIntegrityError);

    // Unlocking with correct passphrase succeeds.
    const unlockedFromPass = await unlockVaultWithPassphrase({
      userId,
      keyVersion: bundle.keyVersion,
      publicKeySpkiB64: bundle.publicKeySpkiB64,
      passphraseBackup: bundle.encryptedPrivateKeyPassphrase,
      passphrase: "VaultPassphrase!2026",
    });
    expect(toHex(unlockedFromPass.privateKeyPkcs8)).toBe(toHex(unlocked.privateKeyPkcs8));

    // Malformed or wrong recovery code fails cleanly.
    const { recoveryCode: wrongRecoveryCode } = generateRecoveryCode();
    await expect(
      recoverVaultWithCode({
        userId,
        keyVersion: bundle.keyVersion,
        publicKeySpkiB64: bundle.publicKeySpkiB64,
        recoveryBackup: bundle.encryptedPrivateKeyRecovery,
        recoveryCode: "FV1-INVALID",
        newPassphrase: "NewPassphrase!2026",
        kdfParams: TEST_ARGON2ID_PARAMS,
      }),
    ).rejects.toThrow(CryptoValidationError);

    await expect(
      recoverVaultWithCode({
        userId,
        keyVersion: bundle.keyVersion,
        publicKeySpkiB64: bundle.publicKeySpkiB64,
        recoveryBackup: bundle.encryptedPrivateKeyRecovery,
        recoveryCode: wrongRecoveryCode,
        newPassphrase: "NewPassphrase!2026",
        kdfParams: TEST_ARGON2ID_PARAMS,
      }),
    ).rejects.toThrow(CryptoIntegrityError);

    // Valid recovery code recovers private key and re-wraps under new passphrase.
    const recovered = await recoverVaultWithCode({
      userId,
      keyVersion: bundle.keyVersion,
      publicKeySpkiB64: bundle.publicKeySpkiB64,
      recoveryBackup: bundle.encryptedPrivateKeyRecovery,
      recoveryCode,
      newPassphrase: "BrandNewPassphrase!2026",
      kdfParams: TEST_ARGON2ID_PARAMS,
    });
    expect(toHex(recovered.unlocked.privateKeyPkcs8)).toBe(toHex(unlocked.privateKeyPkcs8));

    const reunlocked = await unlockVaultWithPassphrase({
      userId,
      keyVersion: bundle.keyVersion,
      publicKeySpkiB64: bundle.publicKeySpkiB64,
      passphraseBackup: recovered.newPassphraseBackup,
      passphrase: "BrandNewPassphrase!2026",
    });
    expect(toHex(reunlocked.privateKeyPkcs8)).toBe(toHex(unlocked.privateKeyPkcs8));

    // InMemoryKeyStore zeroes private key bytes on lock().
    const store = new InMemoryKeyStore();
    store.setUnlocked(reunlocked);
    const heldBuffer = store.getUnlocked()!.privateKeyPkcs8;
    expect(store.isUnlockedForUser(userId)).toBe(true);
    store.lock();
    expect(store.getUnlocked()).toBeNull();
    expect(heldBuffer.every((b) => b === 0)).toBe(true);
  });

  it("encrypts a File locally, verifies SHA-256 integrity, and decrypts round-trip", async () => {
    const userId = "owner-user-1";
    const { unlocked } = await initializeVaultKeyBundle({
      userId,
      passphrase: "VaultPassphrase!2026",
      kdfParams: TEST_ARGON2ID_PARAMS,
    });

    const originalText = "%PDF-1.7 fake passport pdf bytes";
    const file = new File([originalText], "passport.pdf", {
      type: "application/pdf",
    });

    const uploadBundle = await encryptFileForUpload({ file, unlockedKey: unlocked });
    expect(bytesToUtf8(uploadBundle.envelopeBytes.subarray(0, 7))).toBe("FVENC01");
    expect(uploadBundle.ciphertextSha256).toHaveLength(64);

    // Unsupported file types are rejected before encryption.
    const badFile = new File(["hello"], "notes.txt", { type: "text/plain" });
    await expect(encryptFileForUpload({ file: badFile, unlockedKey: unlocked })).rejects.toThrow(
      CryptoValidationError,
    );

    // Decryption succeeds with valid ciphertext & SHA-256.
    const decrypted = await decryptDownloadedDocument({
      documentId: uploadBundle.documentId,
      expectedCiphertextSha256: uploadBundle.ciphertextSha256,
      encryptionVersion: 1,
      wrappedDek: uploadBundle.wrappedDek,
      encryptedBytes: uploadBundle.envelopeBytes,
      unlockedKey: unlocked,
    });
    expect(bytesToUtf8(decrypted)).toBe(originalText);

    // Tampered ciphertext fails SHA-256 integrity check before decryption.
    const tampered = new Uint8Array(uploadBundle.envelopeBytes);
    tampered[tampered.length - 1] ^= 0xff;
    await expect(
      decryptDownloadedDocument({
        documentId: uploadBundle.documentId,
        expectedCiphertextSha256: uploadBundle.ciphertextSha256,
        encryptionVersion: 1,
        wrappedDek: uploadBundle.wrappedDek,
        encryptedBytes: tampered,
        unlockedKey: unlocked,
      }),
    ).rejects.toThrow(CryptoIntegrityError);
  });

  it("wraps an owned document DEK for multiple recipients so Bob can decrypt without server key access", async () => {
    const { unlocked: aliceKey } = await initializeVaultKeyBundle({
      userId: "alice-id",
      passphrase: "AliceVaultPass!2026",
      kdfParams: TEST_ARGON2ID_PARAMS,
    });
    const { unlocked: bobKey } = await initializeVaultKeyBundle({
      userId: "bob-id",
      passphrase: "BobVaultPass!2026",
      kdfParams: TEST_ARGON2ID_PARAMS,
    });
    const { unlocked: eveKey } = await initializeVaultKeyBundle({
      userId: "eve-id",
      passphrase: "EveVaultPass!2026",
      kdfParams: TEST_ARGON2ID_PARAMS,
    });

    const secretContent = "Shared Family Insurance PDF Bytes";
    const file = new File([secretContent], "insurance.pdf", { type: "application/pdf" });
    const uploaded = await encryptFileForUpload({ file, unlockedKey: aliceKey });

    const wrappedForRecipients = await wrapDocumentKeyForRecipients({
      documentId: uploaded.documentId,
      ownerWrappedDek: uploaded.wrappedDek,
      unlockedKey: aliceKey,
      recipients: [
        {
          userId: bobKey.userId,
          publicKeySpkiB64: bobKey.publicKeySpkiB64,
          keyVersion: bobKey.keyVersion,
        },
      ],
    });
    expect(wrappedForRecipients).toHaveLength(1);

    // Bob decrypts using his own unlocked private key + his wrapped DEK.
    const bobPlaintext = await decryptDownloadedDocument({
      documentId: uploaded.documentId,
      expectedCiphertextSha256: uploaded.ciphertextSha256,
      encryptionVersion: 1,
      wrappedDek: wrappedForRecipients[0].wrappedDek,
      encryptedBytes: uploaded.envelopeBytes,
      unlockedKey: bobKey,
    });
    expect(bytesToUtf8(bobPlaintext)).toBe(secretContent);

    // Unauthorized Eve cannot decrypt Bob's wrapped DEK.
    await expect(
      decryptDownloadedDocument({
        documentId: uploaded.documentId,
        expectedCiphertextSha256: uploaded.ciphertextSha256,
        encryptionVersion: 1,
        wrappedDek: wrappedForRecipients[0].wrappedDek,
        encryptedBytes: uploaded.envelopeBytes,
        unlockedKey: eveKey,
      }),
    ).rejects.toThrow(CryptoIntegrityError);
  });
});
