/** Client-side document encryption & decryption workflows combining symmetric and ECIES wrapping. */

import {
  type WrappedDocumentKeyEnvelope,
  unwrapDocumentKeyAsRecipient,
  wrapDocumentKeyForRecipient,
} from "./asymmetric";
import { CRYPTO_FORMAT_VERSION } from "./constants";
import { sha256Hex, wipeBytes } from "./encoding";
import { CryptoIntegrityError, CryptoValidationError } from "./kdf";
import {
  generateDocumentKey,
  openDocumentEnvelope,
  sealDocumentEnvelope,
} from "./symmetric";
import { type UnlockedVaultKey } from "./vault";

export const ALLOWED_DOCUMENT_MIME_TYPES = [
  "application/pdf",
  "image/jpeg",
  "image/png",
] as const;

export type AllowedDocumentMimeType = (typeof ALLOWED_DOCUMENT_MIME_TYPES)[number];

export interface EncryptedUploadBundle {
  documentId: string;
  envelopeBytes: Uint8Array;
  ciphertextSha256: string;
  originalSizeBytes: number;
  mimeType: AllowedDocumentMimeType;
  wrappedDek: WrappedDocumentKeyEnvelope;
}

export function isAllowedDocumentMimeType(mimeType: string): mimeType is AllowedDocumentMimeType {
  return (ALLOWED_DOCUMENT_MIME_TYPES as readonly string[]).includes(mimeType);
}

async function readBlobBytes(blob: Blob): Promise<Uint8Array> {
  if (typeof blob.arrayBuffer === "function") {
    return new Uint8Array(await blob.arrayBuffer());
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(new Uint8Array(reader.result));
      } else {
        reject(new CryptoValidationError("Unable to read file bytes."));
      }
    };
    reader.onerror = () => reject(new CryptoValidationError("Failed to read file."));
    reader.readAsArrayBuffer(blob);
  });
}

/**
 * Encrypt a browser File locally before upload:
 * 1. Validate MIME type (PDF, JPEG, PNG).
 * 2. Generate fresh 256-bit DEK and UUID documentId.
 * 3. Seal plaintext into versioned FVENC01 AES-256-GCM envelope.
 * 4. Wrap DEK for the owner's active ECDH P-256 public key.
 * 5. Compute SHA-256 of ciphertext and wipe DEK from memory.
 */
export async function encryptFileForUpload(params: {
  file: File;
  unlockedKey: UnlockedVaultKey;
}): Promise<EncryptedUploadBundle> {
  if (!isAllowedDocumentMimeType(params.file.type)) {
    throw new CryptoValidationError(
      "Unsupported file type. Only PDF, JPEG, and PNG files are supported.",
    );
  }
  if (params.file.size <= 0) {
    throw new CryptoValidationError("Cannot encrypt an empty file.");
  }

  const documentId = globalThis.crypto.randomUUID();
  const plaintext = await readBlobBytes(params.file);
  const dek = generateDocumentKey();

  try {
    const envelopeBytes = await sealDocumentEnvelope({
      dek,
      plaintext,
      documentId,
      keyVersion: CRYPTO_FORMAT_VERSION,
    });
    const ciphertextSha256 = await sha256Hex(envelopeBytes);
    const wrappedDek = await wrapDocumentKeyForRecipient({
      dek,
      recipientPublicKeySpkiB64: params.unlockedKey.publicKeySpkiB64,
      recipientUserId: params.unlockedKey.userId,
      recipientKeyVersion: params.unlockedKey.keyVersion,
      documentId,
    });

    return {
      documentId,
      envelopeBytes,
      ciphertextSha256,
      originalSizeBytes: plaintext.byteLength,
      mimeType: params.file.type,
      wrappedDek,
    };
  } finally {
    wipeBytes(dek);
    wipeBytes(plaintext);
  }
}

/**
 * Verify downloaded ciphertext SHA-256, unwrap DEK in memory, and decrypt FVENC01 envelope.
 */
export async function decryptDownloadedDocument(params: {
  documentId: string;
  expectedCiphertextSha256: string;
  encryptionVersion: number;
  wrappedDek: WrappedDocumentKeyEnvelope;
  encryptedBytes: Uint8Array;
  unlockedKey: UnlockedVaultKey;
}): Promise<Uint8Array> {
  const actualSha256 = await sha256Hex(params.encryptedBytes);
  if (actualSha256 !== params.expectedCiphertextSha256.toLowerCase()) {
    throw new CryptoIntegrityError(
      "Downloaded ciphertext failed SHA-256 integrity verification.",
    );
  }

  const dek = await unwrapDocumentKeyAsRecipient({
    wrappedKey: params.wrappedDek,
    recipientPrivateKeyPkcs8: params.unlockedKey.privateKeyPkcs8,
    recipientUserId: params.unlockedKey.userId,
    recipientKeyVersion: params.wrappedDek.recipientKeyVersion,
    documentId: params.documentId,
  });

  try {
    return await openDocumentEnvelope({
      dek,
      envelope: params.encryptedBytes,
      documentId: params.documentId,
      keyVersion: params.encryptionVersion,
    });
  } finally {
    wipeBytes(dek);
  }
}

export interface RecipientShareTarget {
  userId: string;
  publicKeySpkiB64: string;
  keyVersion: number;
}

/**
 * Unwrap the owner's DEK in memory and wrap it asymmetrically for each authorized recipient.
 */
export async function wrapDocumentKeyForRecipients(params: {
  documentId: string;
  ownerWrappedDek: WrappedDocumentKeyEnvelope;
  unlockedKey: UnlockedVaultKey;
  recipients: RecipientShareTarget[];
}): Promise<Array<{ recipientUserId: string; wrappedDek: WrappedDocumentKeyEnvelope }>> {
  const dek = await unwrapDocumentKeyAsRecipient({
    wrappedKey: params.ownerWrappedDek,
    recipientPrivateKeyPkcs8: params.unlockedKey.privateKeyPkcs8,
    recipientUserId: params.unlockedKey.userId,
    recipientKeyVersion: params.ownerWrappedDek.recipientKeyVersion,
    documentId: params.documentId,
  });

  try {
    const results: Array<{ recipientUserId: string; wrappedDek: WrappedDocumentKeyEnvelope }> = [];
    for (const recipient of params.recipients) {
      const wrappedDek = await wrapDocumentKeyForRecipient({
        dek,
        recipientPublicKeySpkiB64: recipient.publicKeySpkiB64,
        recipientUserId: recipient.userId,
        recipientKeyVersion: recipient.keyVersion,
        documentId: params.documentId,
      });
      results.push({ recipientUserId: recipient.userId, wrappedDek });
    }
    return results;
  } finally {
    wipeBytes(dek);
  }
}
